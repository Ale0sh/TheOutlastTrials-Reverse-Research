#include "log.h"

#include <cstdarg>
#include <cstdio>

namespace
{
	HANDLE ConsoleOut = INVALID_HANDLE_VALUE;
	HANDLE FileOut = INVALID_HANDLE_VALUE;
	CRITICAL_SECTION Lock;
	bool bReady = false;

	// 控制台每秒行数上限，超出后丢弃控制台侧输出，文件侧不受影响
	const DWORD kConsoleLinesPerSecond = 200;
	DWORD WindowStart = 0;
	DWORD WindowCount = 0;
	DWORD Dropped = 0;

	// 控制台标题，便于在多窗口里定位
	const wchar_t* kTitle = L"sdk-dumploader - live log";

	void WriteAll(HANDLE Target, const char* Data, DWORD Size)
	{
		DWORD Written = 0;
		WriteFile(Target, Data, Size, &Written, nullptr);
	}
}

void Log::Init(const std::wstring& LogFile)
{
	if (!bReady)
	{
		InitializeCriticalSection(&Lock);
		bReady = true;
	}

	// 已有控制台就直接接管，否则新开一个
	if (!GetConsoleWindow())
	{
		if (AllocConsole())
			SetConsoleTitleW(kTitle);
	}
	else
	{
		SetConsoleTitleW(kTitle);
	}

	if (ConsoleOut == INVALID_HANDLE_VALUE)
	{
		ConsoleOut = CreateFileW(L"CONOUT$", GENERIC_WRITE | GENERIC_READ,
			FILE_SHARE_WRITE | FILE_SHARE_READ, nullptr, OPEN_EXISTING, 0, nullptr);
	}

	// 共享读写打开，运行中可直接用记事本或 Get-Content 查看
	if (FileOut == INVALID_HANDLE_VALUE)
	{
		FileOut = CreateFileW(LogFile.c_str(), GENERIC_WRITE,
			FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr);
	}
}

void Log::Line(const char* Format, ...)
{
	char Buffer[2048] = {};
	va_list Args;
	va_start(Args, Format);
	_vsnprintf_s(Buffer, sizeof(Buffer) - 2, _TRUNCATE, Format, Args);
	va_end(Args);

	const size_t Len = strnlen_s(Buffer, sizeof(Buffer));
	if (Len + 2 >= sizeof(Buffer))
		return;

	Buffer[Len] = '\n';
	Buffer[Len + 1] = '\0';

	EnterCriticalSection(&Lock);

	if (FileOut != INVALID_HANDLE_VALUE)
		WriteAll(FileOut, Buffer, static_cast<DWORD>(Len + 1));

	if (ConsoleOut != INVALID_HANDLE_VALUE)
	{
		const DWORD Now = GetTickCount();
		if (Now - WindowStart >= 1000)
		{
			if (Dropped > 0)
			{
				char Note[96] = {};
				const int Written = _snprintf_s(Note, sizeof(Note), _TRUNCATE,
					"[console] suppressed %lu lines\n", Dropped);
				if (Written > 0)
					WriteAll(ConsoleOut, Note, static_cast<DWORD>(Written));
				Dropped = 0;
			}
			WindowStart = Now;
			WindowCount = 0;
		}

		if (WindowCount < kConsoleLinesPerSecond)
		{
			WriteAll(ConsoleOut, Buffer, static_cast<DWORD>(Len + 1));
			++WindowCount;
		}
		else
		{
			++Dropped;
		}
	}

	LeaveCriticalSection(&Lock);
}

void Log::Shutdown()
{
	EnterCriticalSection(&Lock);

	if (FileOut != INVALID_HANDLE_VALUE)
	{
		CloseHandle(FileOut);
		FileOut = INVALID_HANDLE_VALUE;
	}

	if (ConsoleOut != INVALID_HANDLE_VALUE)
	{
		CloseHandle(ConsoleOut);
		ConsoleOut = INVALID_HANDLE_VALUE;
	}

	LeaveCriticalSection(&Lock);
}