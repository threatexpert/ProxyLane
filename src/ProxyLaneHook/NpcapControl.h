#pragma once

enum class NpcapAction { Inspect, Check, EnableIfAuthorized, AuthorizeAndEnable, Disable, AuthorizeAndCheck };
enum class NpcapStatus { Unsupported, Missing, Installed, Ready, NeedsAuthorization, Denied, Cancelled, Failed };
