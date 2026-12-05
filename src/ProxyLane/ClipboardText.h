#pragma once
#include <afxwin.h>

inline DWORD CopyUnicodeText(HWND owner, const CString &text)
{
    const SIZE_T bytes = (static_cast<SIZE_T>(text.GetLength()) + 1) * sizeof(wchar_t);
    HGLOBAL data = GlobalAlloc(GMEM_MOVEABLE, bytes);
    if (!data) return ERROR_OUTOFMEMORY;
    void *target = GlobalLock(data);
    if (!target) { GlobalFree(data); return ERROR_OUTOFMEMORY; }
    memcpy(target, text.GetString(), bytes);
    GlobalUnlock(data);
    if (!::OpenClipboard(owner)) { GlobalFree(data); return ERROR_BUSY; }
    bool copied = ::EmptyClipboard() && ::SetClipboardData(CF_UNICODETEXT, data);
    ::CloseClipboard();
    if (copied) return ERROR_SUCCESS; // The clipboard now owns the allocation.
    GlobalFree(data);
    return ERROR_WRITE_FAULT;
}
