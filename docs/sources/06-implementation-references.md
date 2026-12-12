# 06. Материалы для сверки реализации и среды

В [подборке проектов](01-bots.md) удобно искать реализацию по задаче. Здесь собраны ссылки на конкретные файлы и ревизии, спецификации Windows и материалы о среде разработки. Состав инструментов для текущей сборки определяют инструкции соответствующего проекта. Наличие ссылки в этом списке не делает инструмент обязательным.

Для интерпретации примеров см. [путь запроса](../protocol/research/26-ig-command-interface.md) и [сравнение локальных каналов](../protocol/research/27-ig-local-channel.md).

## Модели и интерфейсы открытых проектов

| Источник | Материал |
|---|---|
| BudongJW/L2Grinder | [L2Grinder, уведомления #L35-L65](https://github.com/BudongJW/L2Grinder/blob/94aa7b29401bdfd6e2f98038673f0e27306fb6b5/Client/Domain/Service/WorldHandler.cs#L35-L65) |
| BudongJW/L2Grinder | [Контракт L2Grinder](https://github.com/BudongJW/L2Grinder/blob/94aa7b29401bdfd6e2f98038673f0e27306fb6b5/L2BotCore/Domain/Services/HeroServiceInterface.h) |
| BudongJW/L2Grinder | [выбор у L2Grinder #L7](https://github.com/BudongJW/L2Grinder/blob/94aa7b29401bdfd6e2f98038673f0e27306fb6b5/L2BotDll/dllmain.cpp#L7) |
| L2-Net/L2Net | [Диспетчер команд #L968-L976](https://github.com/L2-Net/L2Net/blob/9be33da637c765b4a52704dae342bdfc21be17e3/Code/Scripting/ScriptEngineThread.cs#L968-L976) |
| L2-Net/L2Net | [Разбор аргумента #L2665-L2672](https://github.com/L2-Net/L2Net/blob/9be33da637c765b4a52704dae342bdfc21be17e3/Code/Scripting/Handlers/Script_Handlers_L2.cs#L2665-L2672) |
| L2-Net/L2Net | [Семантика повторного выбора](https://github.com/L2-Net/L2Net/blob/9be33da637c765b4a52704dae342bdfc21be17e3/docs/HTML/Commands/TARGET.html) |
| Ssttuudd/Rafflesia | [Запись координат в Root #L47-L58](https://github.com/Ssttuudd/Rafflesia/blob/65e13ba76dc158c414abdc24154b57cd884d03e5/Root/Ipc.cpp#L47-L58) |
| Ssttuudd/Rafflesia | [срок жизни Root по описанию автора #L60-L65](https://github.com/Ssttuudd/Rafflesia/blob/65e13ba76dc158c414abdc24154b57cd884d03e5/README.md#L60-L65) |
| ciws/L2Bot | [Диспетчер прикладных операций #L22-L32](https://github.com/ciws/L2Bot/blob/1c761182949a4fca46fc004c981931963d1a02e0/L2BotCore/Domain/Services/IncomingMessageProcessor.h#L22-L32) |
| ciws/L2Bot | [Контракт ciws](https://github.com/ciws/L2Bot/blob/1c761182949a4fca46fc004c981931963d1a02e0/L2BotCore/Domain/Services/HeroServiceInterface.h) |
| ciws/L2Bot | [Методы панели ciws #L70-L99](https://github.com/ciws/L2Bot/blob/1c761182949a4fca46fc004c981931963d1a02e0/Client/Domain/Service/WorldHandler.cs#L70-L99) |
| ciws/L2Bot | [Обработка перемещения #L70-L78](https://github.com/ciws/L2Bot/blob/1c761182949a4fca46fc004c981931963d1a02e0/Client/Domain/Service/WorldHandler.cs#L70-L78) |
| ciws/L2Bot | [Описание механизма автором #L93-L96](https://github.com/ciws/L2Bot/blob/1c761182949a4fca46fc004c981931963d1a02e0/README.md#L93-L96) |
| ciws/L2Bot | [Приём команды в ядре #L101-L119](https://github.com/ciws/L2Bot/blob/1c761182949a4fca46fc004c981931963d1a02e0/L2BotCore/Domain/Services/WorldHandler.h#L101-L119) |
| ciws/L2Bot | [Состав поставки ciws #L23-L42](https://github.com/ciws/L2Bot/blob/1c761182949a4fca46fc004c981931963d1a02e0/README.md#L23-L42) |
| ciws/L2Bot | [Состав проекта ciws #L23-L36](https://github.com/ciws/L2Bot/blob/1c761182949a4fca46fc004c981931963d1a02e0/README.md#L23-L36) |
| ciws/L2Bot | [жизненный цикл ciws по описанию автора #L38-L43](https://github.com/ciws/L2Bot/blob/1c761182949a4fca46fc004c981931963d1a02e0/README.md#L38-L43) |
| ciws/L2Bot | [операции службы героя #L9-L20](https://github.com/ciws/L2Bot/blob/1c761182949a4fca46fc004c981931963d1a02e0/L2BotCore/Domain/Services/HeroServiceInterface.h#L9-L20) |
| ciws/L2Bot | [сборка исполнителя #L112-L120](https://github.com/ciws/L2Bot/blob/1c761182949a4fca46fc004c981931963d1a02e0/L2BotDll/Versions/Interlude/AbstractFactory.h#L112-L120) |
| ciws/L2Bot | [сборка репозитория #L40-L48](https://github.com/ciws/L2Bot/blob/1c761182949a4fca46fc004c981931963d1a02e0/L2BotDll/Versions/Interlude/AbstractFactory.h#L40-L48) |
| ciws/L2Bot | [создание и обновление модели героя #L35-L70](https://github.com/ciws/L2Bot/blob/1c761182949a4fca46fc004c981931963d1a02e0/L2BotDll/Versions/Interlude/Factories/HeroFactory.h#L35-L70) |
| k0t9i/L2Bot2.0 | [k0t9i, обе проверки #L34-L64](https://github.com/k0t9i/L2Bot2.0/blob/fa078bcead5bd68c4ee4558212c683693022da6f/Client/Domain/Service/WorldHandler.cs#L34-L64) |
| k0t9i/L2Bot2.0 | [Контракт k0t9i](https://github.com/k0t9i/L2Bot2.0/blob/fa078bcead5bd68c4ee4558212c683693022da6f/L2BotCore/Domain/Services/HeroServiceInterface.h) |
| k0t9i/L2Bot2.0 | [Описание канала проекта #L14-L16](https://github.com/k0t9i/L2Bot2.0/blob/fa078bcead5bd68c4ee4558212c683693022da6f/README.md#L14-L16) |
| k0t9i/L2Bot2.0 | [выбор типа хука у k0t9i #L7](https://github.com/k0t9i/L2Bot2.0/blob/fa078bcead5bd68c4ee4558212c683693022da6f/L2BotDll/dllmain.cpp#L7) |
| raw.githubusercontent.com | [AUTOLOGIN.md](https://raw.githubusercontent.com/gigabelka/l2py-highfive-client-l2jmobius/main/docs/AUTOLOGIN.md) |
| xarkes/L2Bot | [dllmain.cpp](https://github.com/xarkes/L2Bot/blob/master/L2BotLib/dllmain.cpp) |
| xarkes/L2Bot | [Поставка xarkes](https://github.com/xarkes/L2Bot/blob/590d7231d67f1a8e7cd0048c3a3f891472c7c1bf/README.md) |
| xarkes/L2Bot | [уведомление о подключении L2BotLib #L323-L339](https://github.com/xarkes/L2Bot/blob/590d7231d67f1a8e7cd0048c3a3f891472c7c1bf/L2BotLib/dllmain.cpp#L323-L339) |

## Windows и межпроцессное взаимодействие

| Источник | Материал |
|---|---|
| learn.microsoft.com | [Microsoft, Hooks Overview](https://learn.microsoft.com/en-us/windows/win32/winmsg/about-hooks) |
| learn.microsoft.com | [Microsoft, Named Pipes](https://learn.microsoft.com/en-us/windows/win32/ipc/named-pipes) |
| learn.microsoft.com | [Время жизни модуля Windows](https://learn.microsoft.com/en-us/windows/win32/api/libloaderapi/nf-libloaderapi-getmodulehandleexw) |
| learn.microsoft.com | [Загрузка во время работы](https://learn.microsoft.com/en-us/windows/win32/dlls/run-time-dynamic-linking) |
| learn.microsoft.com | [Загрузка при запуске](https://learn.microsoft.com/en-us/windows/win32/dlls/load-time-dynamic-linking) |
| learn.microsoft.com | [Ограничения инициализации](https://learn.microsoft.com/en-us/windows/win32/dlls/dynamic-link-library-best-practices) |
| learn.microsoft.com | [Оконное сообщение WM_SIZE](https://learn.microsoft.com/en-us/windows/win32/winmsg/wm-size) |
| learn.microsoft.com | [Поля CWPSTRUCT](https://learn.microsoft.com/en-us/windows/win32/api/winuser/ns-winuser-cwpstruct) |
| learn.microsoft.com | [Точка входа DLL](https://learn.microsoft.com/en-us/windows/win32/dlls/dynamic-link-library-entry-point-function) |
| learn.microsoft.com | [Формат PE и таблицы образа](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format) |
| learn.microsoft.com | [Эмуляция x86 и x64](https://learn.microsoft.com/en-us/windows/arm/apps-on-arm-x86-emulation) |
| learn.microsoft.com | [контракт CallWndProc](https://learn.microsoft.com/en-us/windows/win32/winmsg/callwndproc) |
| learn.microsoft.com | [контракт GetMsgProc](https://learn.microsoft.com/en-us/windows/win32/winmsg/getmsgproc) |

## Среда разработки и сборка

| Источник | Материал |
|---|---|
| aka.ms | [Скачать VC++ Runtime x86](https://aka.ms/vc14/vc_redist.x86.exe) |
| aka.ms | [Скачать установщик](https://aka.ms/vs/17/release/vs_buildtools.exe) |
| doc.rust-lang.org | [Типы библиотек Rust](https://doc.rust-lang.org/reference/linkage.html) |
| go.dev | [Скачать Go](https://go.dev/dl/) |
| learn.microsoft.com | [Выбор компонента отладки](https://learn.microsoft.com/en-us/windows-hardware/drivers/debugger/debugger-download-tools) |
| learn.microsoft.com | [Кодировки Windows PowerShell](https://learn.microsoft.com/en-us/powershell/module/microsoft.powershell.core/about/about_character_encoding?view=powershell-5.1) |
| learn.microsoft.com | [Скачать Windows SDK](https://learn.microsoft.com/en-us/windows/apps/windows-sdk/downloads) |
| learn.microsoft.com | [Список компонентов #desktop-development-with-c](https://learn.microsoft.com/en-us/visualstudio/install/workload-component-id-vs-build-tools?view=vs-2022#desktop-development-with-c) |
| packages.msys2.org | [Пакет GCC](https://packages.msys2.org/packages/mingw-w64-i686-gcc) |
| pkg.go.dev | [Режимы сборки Go #hdr-Build_modes](https://pkg.go.dev/cmd/go#hdr-Build_modes) |
| rust-lang.github.io | [Выбор тулчейна в rustup](https://rust-lang.github.io/rustup/overrides.html) |
| rust-lang.github.io | [Установка Rust на Windows](https://rust-lang.github.io/rustup/installation/windows.html) |
| rustup.rs | [Скачать rustup](https://rustup.rs/) |
| www.microsoft.com | [Windows 11 ARM64](https://www.microsoft.com/software-download/windows11arm64) |
| www.msys2.org | [Как MSYS2 формирует PATH #path](https://www.msys2.org/wiki/MSYS2-introduction/#path) |
| www.msys2.org | [Скачать MSYS2](https://www.msys2.org/) |
| www.python.org | [Скачать Python](https://www.python.org/downloads/windows/) |

## Справочники инструментов

| Источник | Материал |
|---|---|
| TsudaKageyu/minhook | [minhook](https://github.com/TsudaKageyu/minhook) |
| dariushoule.github.io | [x64dbg-automate-pyclient](https://dariushoule.github.io/x64dbg-automate-pyclient/) |
| dariushoule/x64dbg-automate | [x64dbg-automate](https://github.com/dariushoule/x64dbg-automate) |
| frida/frida-gum | [frida-gum](https://github.com/frida/frida-gum) |
| help.x64dbg.com | [ConditionalBreakpoint.html](https://help.x64dbg.com/en/latest/introduction/ConditionalBreakpoint.html) |
| help.x64dbg.com | [SetBreakpointFastResume.html](https://help.x64dbg.com/en/latest/commands/conditional-breakpoint-control/SetBreakpointFastResume.html) |
| help.x64dbg.com | [SetBreakpointLog.html](https://help.x64dbg.com/en/latest/commands/conditional-breakpoint-control/SetBreakpointLog.html) |
| help.x64dbg.com | [TraceSetLogFile.html](https://help.x64dbg.com/en/latest/commands/tracing/TraceSetLogFile.html) |
| help.x64dbg.com | [index.html](https://help.x64dbg.com/en/latest/commands/script/index.html) |
| help.x64dbg.com | [latest](https://help.x64dbg.com/en/latest/) |
| learn.microsoft.com | [Process Explorer](https://learn.microsoft.com/en-us/sysinternals/downloads/process-explorer) |
| microsoft/Detours | [Detours](https://github.com/microsoft/Detours) |
| pypi.org | [Пакет на PyPI](https://pypi.org/project/x64dbg_automate/0.9.2/) |
| pypi.org | [Файлы psutil 6.1.1 #files](https://pypi.org/project/psutil/6.1.1/#files) |
| x64dbg.com | [x64dbg.com](https://x64dbg.com) |
| x64dbg/x64dbg | [releases](https://github.com/x64dbg/x64dbg/releases) |
| x64dbg/x64dbg | [Скачать x64dbg](https://github.com/x64dbg/x64dbg/releases/latest) |

[Общий каталог](README.md)
