#pragma once
#include <windows.h>
#include <atomic>
#include "AdminHelperProtocol.h"

namespace AdminHelperIo
{
	// Applies to both directions, including attribute-only server PID queries.
	const DWORD ClientSecurity = SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION;

	inline HANDLE OpenForOwnerCheck(const char* name)
	{
		return CreateFileA(name, FILE_READ_ATTRIBUTES, 0, nullptr, OPEN_EXISTING, ClientSecurity, nullptr);
	}

	// The datagram thread only signals a broken transport. Retry scheduling
	// and resets run on the GUI thread, driven by the existing guard timer.
	class RelayRecovery
	{
		std::atomic<bool> pending{false};
		DWORD last = 0, delay = 0;
		bool configured = false;
	public:
		NpcapDelivery Lost(bool submitted)
		{
			pending.store(true);
			return submitted ? NpcapDelivery::Unconfirmed : NpcapDelivery::Fallback;
		}
		bool Pending() const { return pending.load(); }
		void Reset(bool ready = false)
		{
			pending.store(false);
			last = delay = 0;
			configured = ready;
		}
		NpcapStatus ConfigurationFailed()
		{
			// No existing relay means normal first-time permission detection.
			if (!configured && !Pending()) return NpcapStatus::NeedsAuthorization;
			pending.store(true);
			return NpcapStatus::RelayUnavailable;
		}
		bool Due(DWORD now)
		{
			if (!Pending() || now - last < delay) return false;
			// Consume this retry. A failed exchange re-arms it; if the driver
			// was removed or now works locally, no relay work is left.
			pending.store(false);
			last = now;
			delay = !delay ? 2000 : delay >= 15000 ? 30000 : delay * 2;
			return true;
		}
	};

	// A submitted attach owns its pipe until its reply is complete. All
	// reads and teardown run on the GUI thread, including on profile stop.
	class AttachReply
	{
		HANDLE pipe = INVALID_HANDLE_VALUE;
		OVERLAPPED ov = {};
		DWORD received = 0;
		DWORD started = 0;
		DWORD timeoutMs = DefaultTimeoutMs;
		bool reading = false;
		HANDLE watch = nullptr;
		void Unwatch()
		{
			if (watch) UnregisterWaitEx(watch, INVALID_HANDLE_VALUE);
			watch = nullptr;
		}
		bool Expired(DWORD now) const
		{
			return timeoutMs != INFINITE && now - started >= timeoutMs;
		}
		DWORD RemainingTimeout(DWORD now) const
		{
			if (timeoutMs == INFINITE) return INFINITE;
			const DWORD elapsed = now - started;
			return elapsed >= timeoutMs ? 0 : timeoutMs - elapsed;
		}
	public:
		static const DWORD DefaultTimeoutMs = 30000;
		AdminHelperProtocol::AttachUiAccessReply value = {};
		enum Result { Pending, Complete, Lost };
		AttachReply() = default;
		AttachReply(const AttachReply&) = delete;
		AttachReply& operator=(const AttachReply&) = delete;
		~AttachReply()
		{
			Unwatch();
			if (reading)
			{
				DWORD ignored = 0;
				CancelIo(pipe);
				GetOverlappedResult(pipe, &ov, &ignored, TRUE);
			}
			if (pipe != INVALID_HANDLE_VALUE) CloseHandle(pipe);
			if (ov.hEvent) CloseHandle(ov.hEvent);
		}
		void Take(HANDLE channel, HANDLE event, DWORD limitMs = DefaultTimeoutMs)
		{
			pipe = channel;
			ov.hEvent = event;
			started = GetTickCount();
			timeoutMs = limitMs;
		}
		// The callback only signals the owner. Unregister before reusing
		// the event for a partial read or destroying the request.
		bool Watch(WAITORTIMERCALLBACK callback, void* context)
		{
			if (!reading) return false;
			if (watch) return true;
			HANDLE handle = nullptr;
			if (!RegisterWaitForSingleObject(&handle, ov.hEvent, callback, context,
				RemainingTimeout(GetTickCount()), WT_EXECUTEONLYONCE)) return false;
			watch = handle;
			return true;
		}
		Result Poll(DWORD waitMs = 0)
		{
			while (received < sizeof(value))
			{
				DWORD count = 0;
				if (!reading)
				{
					HANDLE event = ov.hEvent;
					ov = {};
					ov.hEvent = event;
					if (!ResetEvent(event)) return Lost;
					if (!ReadFile(pipe, reinterpret_cast<BYTE*>(&value) + received,
						static_cast<DWORD>(sizeof(value)) - received, &count, &ov))
					{
						if (GetLastError() != ERROR_IO_PENDING) return Lost;
						reading = true;
					}
				}
				if (reading)
				{
					const DWORD w = WaitForSingleObject(ov.hEvent, waitMs);
					if (w == WAIT_TIMEOUT)
					{
						if (Expired(GetTickCount()))
						{
							Unwatch();
							return Lost;
						}
						return Pending;
					}
					if (w != WAIT_OBJECT_0) return Lost;
					waitMs = 0;
					Unwatch();
					reading = false;
					if (!GetOverlappedResult(pipe, &ov, &count, FALSE)) return Lost;
				}
				if (!count) return Lost;
				received += count;
			}
			value.detail[sizeof(value.detail) - 1] = 0;
			return Complete;
		}
	};

	// One deadline covers header, body and reply, including partial transfers.
	// The caller serializes requests and closes the pipe after any failure.
	class Exchange
	{
		HANDLE pipe, event;
		DWORD start, budget;
	public:
		Exchange(HANDLE channel, HANDLE ready, DWORD timeout)
			: pipe(channel), event(ready), start(GetTickCount()), budget(timeout) {}

		bool Transfer(void* data, DWORD remaining, bool write)
		{
			BYTE* cursor = static_cast<BYTE*>(data);
			while (remaining)
			{
				if (GetTickCount() - start >= budget) return false;
				OVERLAPPED ov = {};
				ov.hEvent = event;
				if (!ResetEvent(event)) return false;
				DWORD count = 0;
				BOOL ok = write ? WriteFile(pipe, cursor, remaining, &count, &ov)
					: ReadFile(pipe, cursor, remaining, &count, &ov);
				if (!ok)
				{
					if (GetLastError() != ERROR_IO_PENDING) return false;
					const DWORD elapsed = GetTickCount() - start;
					if (elapsed >= budget || WaitForSingleObject(event, budget - elapsed) != WAIT_OBJECT_0)
					{
						// Drain the cancellation before releasing stack-owned buffers.
						CancelIo(pipe);
						// A final write can complete concurrently with cancellation.
						// Count it as submitted even if no reply budget remains.
						if (!GetOverlappedResult(pipe, &ov, &count, TRUE)) return false;
					}
					else if (!GetOverlappedResult(pipe, &ov, &count, FALSE)) return false;
				}
				if (!count) return false;
				cursor += count;
				remaining -= count;
			}
			return true;
		}
		bool Write(const void* data, DWORD bytes)
		{
			return Transfer(const_cast<void*>(data), bytes, true);
		}
		bool Submit(AdminHelperProtocol::OpCode op, const void* head, DWORD headBytes,
			const void* extra, DWORD extraBytes)
		{
			const AdminHelperProtocol::RequestHeader request = {
				AdminHelperProtocol::Magic, AdminHelperProtocol::Version, static_cast<DWORD>(op), headBytes + extraBytes
			};
			return Write(&request, sizeof(request)) && Write(head, headBytes) && Write(extra, extraBytes);
		}
		bool Read(void* data, DWORD bytes) { return Transfer(data, bytes, false); }
	};
}
