#pragma once
#include <afxstr.h>

namespace LogonStartup
{
    struct Entry
    {
        bool present = false;
        CString executable;
        CString profile;
    };

    LONG Read(Entry& entry);
    LONG Enable(const CString& executable, const CString& profile);
    LONG Disable();
    CString ProfileProblem(const CString& configPath, const CString& profile);
}
