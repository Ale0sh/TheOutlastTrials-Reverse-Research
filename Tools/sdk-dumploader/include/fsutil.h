#pragma once

#include <Windows.h>
#include <string>

// 路径与文件操作
namespace Fs
{
	// 当前 exe 所在目录
	std::wstring ExeDir();

	// 读取 ini 中的字符串项，缺失时返回默认值
	std::wstring IniStr(const std::wstring& File, const wchar_t* Section, const wchar_t* Key, const wchar_t* Fallback);

	// 拼接两段路径
	std::wstring Join(const std::wstring& A, const std::wstring& B);

	// 文件是否存在
	bool FileExists(const std::wstring& Path);

	// 目录是否存在
	bool DirExists(const std::wstring& Path);

	// 逐级创建目录
	bool MakeDirs(const std::wstring& Path);

	// 删除单个文件
	bool DeleteFileIfExists(const std::wstring& Path);

	// 取路径的父目录
	std::wstring Parent(const std::wstring& Path);

	// 查询指定进程的完整映像路径
	std::wstring ProcessImagePath(DWORD Pid);
}