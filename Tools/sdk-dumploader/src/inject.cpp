#include "inject.h"

#include <Psapi.h>

namespace
{
	// 目标进程内某个模块的基址，失败返回 0
	ULONGLONG TargetModuleBase(HANDLE Process, const wchar_t* NamePart)
	{
		HMODULE Mods[1024] = {};
		DWORD Need = 0;
		if (!EnumProcessModulesEx(Process, Mods, sizeof(Mods), &Need, LIST_MODULES_ALL))
			return 0;

		const size_t Total = Need / sizeof(HMODULE);
		for (size_t i = 0; i < Total && i < 1024; ++i)
		{
			wchar_t Name[MAX_PATH] = {};
			if (!GetModuleBaseNameW(Process, Mods[i], Name, MAX_PATH))
				continue;

			wchar_t LowerName[MAX_PATH] = {};
			wchar_t LowerPart[MAX_PATH] = {};
			for (int k = 0; Name[k] && k < MAX_PATH; ++k)
				LowerName[k] = static_cast<wchar_t>(towlower(Name[k]));
			for (int k = 0; NamePart[k] && k < MAX_PATH; ++k)
				LowerPart[k] = static_cast<wchar_t>(towlower(NamePart[k]));

			if (wcsstr(LowerName, LowerPart) != nullptr)
				return reinterpret_cast<ULONGLONG>(Mods[i]);
		}
		return 0;
	}

	// 取目标进程可用的导出地址
	// 同一启动周期内系统 dll 在各进程基址一致，优先用本进程地址；
	// 若目标模块基址可读则按模块内偏移换算，覆盖基址不同的情况
	ULONGLONG RemoteExport(HANDLE Process, const wchar_t* ModuleName, const char* Name)
	{
		HMODULE Local = GetModuleHandleW(ModuleName);
		if (!Local)
			Local = LoadLibraryW(ModuleName);
		if (!Local)
			return 0;

		const ULONGLONG LocalProc = reinterpret_cast<ULONGLONG>(GetProcAddress(Local, Name));
		if (!LocalProc)
			return 0;

		const ULONGLONG LocalBase = reinterpret_cast<ULONGLONG>(Local);
		const ULONGLONG Rva = LocalProc - LocalBase;

		const ULONGLONG TargetBase = TargetModuleBase(Process, ModuleName);
		if (TargetBase && TargetBase != LocalBase)
			return TargetBase + Rva;

		return LocalProc;
	}

	// 在目标进程分配宽字符串参数块
	ULONGLONG RemoteWideString(HANDLE Process, const std::wstring& Text)
	{
		const SIZE_T Bytes = (Text.size() + 1) * sizeof(wchar_t);
		auto Remote = reinterpret_cast<ULONGLONG>(VirtualAllocEx(Process, nullptr, Bytes,
			MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE));
		if (!Remote)
			return 0;

		if (!WriteProcessMemory(Process, reinterpret_cast<LPVOID>(Remote), Text.c_str(), Bytes, nullptr))
		{
			VirtualFreeEx(Process, reinterpret_cast<LPVOID>(Remote), 0, MEM_RELEASE);
			return 0;
		}

		return Remote;
	}
}

bool Inject::LoadRemote(HANDLE Process, const std::wstring& DllPath, DWORD& OutStage)
{
	OutStage = 0;
	if (DllPath.empty())
	{
		OutStage = 1;
		return false;
	}

	const ULONGLONG Address = RemoteExport(Process, L"kernel32.dll", "LoadLibraryW");
	if (!Address)
	{
		OutStage = 2;
		return false;
	}

	const ULONGLONG Arg = RemoteWideString(Process, DllPath);
	if (!Arg)
	{
		OutStage = 3;
		return false;
	}

	HANDLE Thread = CreateRemoteThread(Process, nullptr, 0,
		reinterpret_cast<LPTHREAD_START_ROUTINE>(Address),
		reinterpret_cast<LPVOID>(Arg), 0, nullptr);
	if (!Thread)
	{
		VirtualFreeEx(Process, reinterpret_cast<LPVOID>(Arg), 0, MEM_RELEASE);
		OutStage = 4;
		return false;
	}

	const DWORD Wait = WaitForSingleObject(Thread, 120000);
	DWORD Code = 0;
	GetExitCodeThread(Thread, &Code);
	CloseHandle(Thread);
	VirtualFreeEx(Process, reinterpret_cast<LPVOID>(Arg), 0, MEM_RELEASE);

	if (Wait != WAIT_OBJECT_0)
	{
		OutStage = 5;
		return false;
	}

	if (Code == 0)
	{
		OutStage = 6;
		return false;
	}

	OutStage = 100;
	return true;
}

bool Inject::UnloadRemote(HANDLE Process, ULONGLONG RemoteBase)
{
	if (!RemoteBase)
		return false;

	const ULONGLONG Address = RemoteExport(Process, L"kernel32.dll", "FreeLibrary");
	if (!Address)
		return false;

	ULONGLONG Arg = RemoteBase;
	HANDLE Thread = CreateRemoteThread(Process, nullptr, 0,
		reinterpret_cast<LPTHREAD_START_ROUTINE>(Address),
		reinterpret_cast<LPVOID>(Arg), 0, nullptr);
	if (!Thread)
		return false;

	WaitForSingleObject(Thread, 30000);
	CloseHandle(Thread);
	return true;
}