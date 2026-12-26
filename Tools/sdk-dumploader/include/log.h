#pragma once

#include <Windows.h>
#include <string>

// 日志输出：文件与控制台双写
namespace Log
{
	void Init(const std::wstring& LogFile);
	void Line(const char* Format, ...);
	void Shutdown();
}