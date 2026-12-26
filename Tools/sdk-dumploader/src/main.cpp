#include <Windows.h>

#include "fsutil.h"
#include "inject.h"
#include "log.h"

#include <string>

namespace
{
	struct Options
	{
		std::wstring GameRoot;
		std::wstring PayloadDll;
		std::wstring DumperDll;
		std::wstring ExtraDll;
		std::wstring StageDir;
		DWORD DumpWaitSec = 1200;
		DWORD InjectDelayMs = 30000;
		bool bKeepGame = false;
	};

	// 从 exe 所在目录逐级上溯，找含游戏本体的根目录
	std::wstring GuessGameRoot()
	{
		std::wstring Probe = Fs::ExeDir();
		for (int i = 0; i < 6 && !Probe.empty(); ++i)
		{
			if (Fs::FileExists(Fs::Join(Probe, L"OPP\\Binaries\\Win64\\TOTClient-Win64-Shipping.exe")))
				return Probe;
			Probe = Fs::Parent(Probe);
		}
		return {};
	}

	void ParseArgs(Options& Out)
	{
		int Count = 0;
		LPWSTR* Args = CommandLineToArgvW(GetCommandLineW(), &Count);
		if (!Args)
			return;
		for (int i = 1; i < Count; ++i)
		{
			const std::wstring Key = Args[i];
			const bool bNext = (i + 1 < Count);
			if (Key == L"--game-root" && bNext)
				Out.GameRoot = Args[++i];
			else if (Key == L"--payload-dll" && bNext)
				Out.PayloadDll = Args[++i];
			else if (Key == L"--dumper-dll" && bNext)
				Out.DumperDll = Args[++i];
			else if (Key == L"--extra-dll" && bNext)
				Out.ExtraDll = Args[++i];
			else if (Key == L"--stage-dir" && bNext)
				Out.StageDir = Args[++i];
			else if (Key == L"--dump-wait" && bNext)
				Out.DumpWaitSec = static_cast<DWORD>(_wtoi(Args[++i]));
			else if (Key == L"--inject-delay" && bNext)
				Out.InjectDelayMs = static_cast<DWORD>(_wtoi(Args[++i]));
			else if (Key == L"--keep-game")
				Out.bKeepGame = true;
		}
		LocalFree(Args);
	}

	bool ResolveDefaults(Options& Out)
	{
		if (Out.GameRoot.empty())
			Out.GameRoot = GuessGameRoot();
		if (Out.GameRoot.empty())
			return false;

		if (Out.PayloadDll.empty())
			Out.PayloadDll = Fs::Join(Fs::ExeDir(), L"EACPayload.dll");
		if (!Fs::FileExists(Out.PayloadDll))
			return false;

		if (Out.DumperDll.empty())
			Out.DumperDll = Fs::Join(Fs::ExeDir(), L"Dumper-7.dll");
		if (!Fs::FileExists(Out.DumperDll))
			return false;

		if (Out.StageDir.empty())
			Out.StageDir = Fs::Join(Fs::ExeDir(), L"..\\sdk");
		return Fs::MakeDirs(Out.StageDir);
	}

	// 子进程继承这些变量：payload 读前五个，Dumper-7 读后两个
	void SetChildEnv(const Options& Opt)
	{
		SetEnvironmentVariableW(L"EACBYPASS_MODE", L"stub");
		SetEnvironmentVariableW(L"EACBYPASS_REPORT", L"drop");
		SetEnvironmentVariableW(L"EACBYPASS_BLOCK_RELAUNCH", L"1");
		SetEnvironmentVariableW(L"EACBYPASS_CONSOLE", L"1");
		SetEnvironmentVariableW(L"EACBYPASS_INJECT_DELAY", std::to_wstring(Opt.InjectDelayMs).c_str());

		// 分号分隔，payload 逐个 LoadLibraryW
		std::wstring List = Opt.DumperDll;
		if (!Opt.ExtraDll.empty())
			List += L";" + Opt.ExtraDll;
		SetEnvironmentVariableW(L"EACBYPASS_INJECT_DLL", List.c_str());

		SetEnvironmentVariableW(L"DUMPER7_CONFIG",
			Fs::Join(Fs::Join(Fs::ExeDir(), L".."), L"config\\Dumper-7.ini").c_str());
		SetEnvironmentVariableW(L"DUMPER7_OUT", Opt.StageDir.c_str());

		SetEnvironmentVariableW(L"SteamAppId", L"1304930");
		SetEnvironmentVariableW(L"SteamGameId", L"1304930");
	}

	bool WaitForFile(const std::wstring& Path, DWORD TimeoutSec)
	{
		const ULONGLONG Start = GetTickCount64();
		for (;;)
		{
			if (Fs::FileExists(Path))
				return true;
			if (GetTickCount64() - Start > static_cast<ULONGLONG>(TimeoutSec) * 1000)
				return false;
			Sleep(1000);
		}
	}

	// 挂起态拉起游戏本体，跳过 start_protected_game.exe
	bool SpawnSuspended(const std::wstring& GameRoot, PROCESS_INFORMATION& Pi)
	{
		const std::wstring Exe = Fs::Join(GameRoot, L"OPP\\Binaries\\Win64\\TOTClient-Win64-Shipping.exe");
		const std::wstring Dir = Fs::Parent(Exe);
		if (!Fs::FileExists(Exe))
			return false;

		std::wstring Cmd = L"\"" + Exe + L"\"";

		STARTUPINFOW Si = {};
		Si.cb = sizeof(Si);
		Si.dwFlags = STARTF_USESHOWWINDOW;
		Si.wShowWindow = SW_SHOWNORMAL;

		return CreateProcessW(Exe.c_str(), Cmd.data(), nullptr, nullptr, FALSE,
			CREATE_SUSPENDED | CREATE_UNICODE_ENVIRONMENT, nullptr, Dir.c_str(), &Si, &Pi) != FALSE;
	}
}

int wmain()
{
	Options Opt;
	ParseArgs(Opt);

	Log::Init(Fs::Join(Fs::ExeDir(), L"sdk-dumploader.log"));
	Log::Line("=== sdk-dumploader ===");

	if (!ResolveDefaults(Opt))
	{
		Log::Line("FATAL 缺少游戏目录 / EACPayload.dll / Dumper-7.dll");
		Log::Shutdown();
		return 2;
	}

	Log::Line("game root : %ls", Opt.GameRoot.c_str());
	Log::Line("payload   : %ls", Opt.PayloadDll.c_str());
	Log::Line("dumper dll: %ls", Opt.DumperDll.c_str());
	Log::Line("stage dir : %ls", Opt.StageDir.c_str());
	Log::Line("inject delay: %u ms", Opt.InjectDelayMs);

	SetChildEnv(Opt);

	const std::wstring DoneMarker = Fs::Join(Opt.StageDir, L"dumper_generation_done");
	const std::wstring StageLog = Fs::Join(Opt.StageDir, L"dumper7_stage.log");
	Fs::DeleteFileIfExists(DoneMarker);
	Fs::DeleteFileIfExists(StageLog);

	int Exit = 0;
	PROCESS_INFORMATION Pi = {};

	do
	{
		if (!SpawnSuspended(Opt.GameRoot, Pi))
		{
			Log::Line("FATAL 挂起启动失败 err=%lu", GetLastError());
			Exit = 3;
			break;
		}
		Log::Line("game pid %lu (suspended)", Pi.dwProcessId);

		// 主线程冻结期间注入自包含 payload，此时 EAC 驱动尚未附着到该进程
		DWORD Stage = 0;
		if (!Inject::LoadRemote(Pi.hProcess, Opt.PayloadDll, Stage))
		{
			Log::Line("FATAL payload 注入失败 stage=%lu err=%lu", Stage, GetLastError());
			Exit = 4;
			break;
		}
		Log::Line("payload injected while suspended");

		ResumeThread(Pi.hThread);
		CloseHandle(Pi.hThread);
		Pi.hThread = nullptr;
		Log::Line("game resumed, payload will load dumper after %u ms", Opt.InjectDelayMs);

		// payload 到点后进程内加载 Dumper-7，其控制台立即出现
		Log::Line("waiting for stage log");
		if (!WaitForFile(StageLog, 420))
			Log::Line("WARN stage 日志未出现");

		Log::Line("waiting for dump, timeout %u s", Opt.DumpWaitSec);
		if (!WaitForFile(DoneMarker, Opt.DumpWaitSec))
		{
			Log::Line("FATAL %u 秒内未完成 dump", Opt.DumpWaitSec);
			Exit = 8;
			break;
		}
		Log::Line("dump finished");
		Sleep(3000);
	} while (false);

	if (!Opt.bKeepGame && Pi.hProcess)
	{
		TerminateProcess(Pi.hProcess, 0);
		WaitForSingleObject(Pi.hProcess, 20000);
		Log::Line("game terminated");
	}

	if (Pi.hProcess)
		CloseHandle(Pi.hProcess);

	Log::Line("exit code %d", Exit);
	Log::Shutdown();
	return Exit;
}