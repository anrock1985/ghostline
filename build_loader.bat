@echo off
call "C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvarsall.bat" x86
cl /nologo /Ox /MD /W3 /DWIN32_LEAN_AND_MEAN /DUNICODE /D_UNICODE C:\Users\anroc\IdeaProjects\ghostline\native\loader_x86.c /Fe:C:\Users\anroc\IdeaProjects\ghostline\ghostline-loader-x86.exe /link /SUBSYSTEM:CONSOLE /MACHINE:X86 advapi32.lib shell32.lib user32.lib
if errorlevel 1 (
    echo Build failed
    exit /b 1
)
echo Built: ghostline-loader-x86.exe