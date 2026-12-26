#pragma once

#include <Windows.h>
#include <string>

// 远程模块加载
namespace Inject
{
	// 走目标进程的 LoadLibraryW 载入 dll
	// OutStage：100 成功，1 空路径，2 取导出失败，3 参数写入失败，4 建线程失败，5 线程超时，6 DllMain 返回 0
	bool LoadRemote(HANDLE Process, const std::wstring& DllPath, DWORD& OutStage);

	// 释放 LoadRemote 载入的模块
	bool UnloadRemote(HANDLE Process, ULONGLONG RemoteBase);
}