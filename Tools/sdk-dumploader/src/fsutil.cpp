#include "fsutil.h"

std::wstring Fs::ExeDir()
{
	wchar_t Buffer[MAX_PATH * 2] = {};
	GetModuleFileNameW(nullptr, Buffer, MAX_PATH * 2);
	const std::wstring Full(Buffer);
	const size_t Cut = Full.find_last_of(L"\\/");
	return Cut == std::wstring::npos ? Full : Full.substr(0, Cut);
}

std::wstring Fs::IniStr(const std::wstring& File, const wchar_t* Section, const wchar_t* Key, const wchar_t* Fallback)
{
	wchar_t Buffer[1024] = {};
	GetPrivateProfileStringW(Section, Key, Fallback, Buffer, 1024, File.c_str());
	return Buffer;
}

std::wstring Fs::Join(const std::wstring& A, const std::wstring& B)
{
	if (A.empty())
		return B;
	if (B.empty())
		return A;
	const wchar_t Last = A.back();
	if (Last == L'\\' || Last == L'/')
		return A + B;
	return A + L"\\" + B;
}

std::wstring Fs::Parent(const std::wstring& Path)
{
	if (Path.empty())
		return {};
	const size_t Cut = Path.find_last_of(L"\\/");
	return Cut == std::wstring::npos ? std::wstring() : Path.substr(0, Cut);
}

bool Fs::FileExists(const std::wstring& Path)
{
	const DWORD Attr = GetFileAttributesW(Path.c_str());
	return Attr != INVALID_FILE_ATTRIBUTES && (Attr & FILE_ATTRIBUTE_DIRECTORY) == 0;
}

bool Fs::DirExists(const std::wstring& Path)
{
	const DWORD Attr = GetFileAttributesW(Path.c_str());
	return Attr != INVALID_FILE_ATTRIBUTES && (Attr & FILE_ATTRIBUTE_DIRECTORY) != 0;
}

bool Fs::MakeDirs(const std::wstring& Path)
{
	if (Path.empty() || DirExists(Path))
		return true;

	std::wstring Acc;
	for (size_t i = 0; i < Path.size(); ++i)
	{
		const wchar_t C = Path[i];
		Acc.push_back(C);

		const bool bSep = (C == L'\\' || C == L'/');
		const bool bLast = (i + 1 == Path.size());
		if (!bSep && !bLast)
			continue;

		// 盘符根不建
		if (Acc.size() <= 3 && Acc.size() >= 2 && Acc[1] == L':')
			continue;

		if (DirExists(Acc) || CreateDirectoryW(Acc.c_str(), nullptr))
			continue;

		if (GetLastError() != ERROR_ALREADY_EXISTS)
			return false;
	}
	return DirExists(Path);
}

bool Fs::DeleteFileIfExists(const std::wstring& Path)
{
	if (!FileExists(Path))
		return true;
	return DeleteFileW(Path.c_str()) != FALSE;
}

std::wstring Fs::ProcessImagePath(DWORD Pid)
{
	HANDLE Handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, Pid);
	if (!Handle)
		return {};

	wchar_t Buffer[MAX_PATH * 2] = {};
	DWORD Size = MAX_PATH * 2;
	const BOOL Ok = QueryFullProcessImageNameW(Handle, 0, Buffer, &Size);
	CloseHandle(Handle);
	return Ok ? std::wstring(Buffer, Size) : std::wstring();
}