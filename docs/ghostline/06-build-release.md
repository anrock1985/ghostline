# 06. Сборка и выпуск

Документ описывает, как из исходников получается Windows-релиз, какие цели
Rust используются, что попадает в архив и как проверяется целостность.

## 1. Требования к машине сборки

| Компонент | Зачем |
|---|---|
| Rust stable + `cargo` | Сборка workspace |
| `i686-w64-mingw32-gcc` | Адаптер, загрузчик, лаунчер |
| `x86_64-w64-mingw32-gcc` | CLI, probe и агент при кросс-сборке |
| `zip`, `unzip` | Упаковка и проверка архива |
| Git | Ревизия и признак dirty в `BUILD-INFO.txt` |

На Windows сборка выполняется в терминале MSYS2 MINGW64; CLI, probe и агент
собираются нативным тулчейном. На macOS/Linux используется кросс-сборка под
`x86_64-pc-windows-gnu`.

## 2. Цели Rust

| Артефакт | Цель | Причина |
|---|---|---|
| `ghostline_adapter.dll` | `i686-pc-windows-gnu` | DLL внутри 32-битного `l2.exe` |
| `ghostline-loader-x86.exe` | `i686-w64-mingw32-gcc` | Нативный x86-загрузчик |
| `ghostline-ctl.exe` | хост или `x86_64-pc-windows-gnu` | 64-битная CLI-обвязка |
| `ghostline-probe.exe` | хост или `x86_64-pc-windows-gnu` | Эталонный клиент канала |
| `ghostline-launcher.exe` | `i686-pc-windows-gnu` | Запускается и на x64, создаёт x64-процессы |
| `ghostline-agent.exe` | как CLI | 64-битный агент |

Лаунчер собирается под x86, потому что эта цель уже нужна адаптеру, а результат
одинаково работает на Windows x64. Агент и CLI собираются 64-битными: они
управляют процессами и не загружаются в игру.

## 3. Порядок сборки

`scripts/build-windows.sh` выполняет шаги выпуска:

```text
0. Удалить builds/, выполнить cargo clean.
1. Проверить наличие компиляторов, zip и unzip.
2. Прочитать version из корневого Cargo.toml, проверить формат A.B.C.
3. Собрать во временном каталоге на том же томе:
   ├─ адаптер (i686)
   ├─ загрузчик (cc32)
   ├─ ghostline-ctl
   ├─ ghostline-probe
   ├─ ghostline-launcher (встраивает ctl/probe/loader/adapter)
   └─ ghostline-agent (встраивает ctl/loader/adapter)
4. Скопировать INSTRUCTIONS.md, error-catalog.md и ghostline.ini.
5. Сгенерировать README.md релиза.
6. Посчитать SHA256SUMS.txt и проверить манифест.
7. Записать BUILD-INFO.txt.
8. Атомарно перенести каталог в builds/ghostline-<версия>/.
9. Упаковать в builds/ghostline-<версия>.zip и проверить архив.
```

Сборка идёт в промежуточный каталог на том же томе, поэтому недосборка не
оставляет наполовину заполненного каталога версии. Прежние выпуски удаляются
шагом 0: пересборка без увеличения версии не сохраняет старый релиз.

### 3.1. Обход отсутствующего `_Unwind_Resume`

Скрипт проверяет, линкуется ли `_Unwind_Resume` с `-lgcc_eh` для текущего
MinGW. Если нет (GCC 16.2+ или старые сборки), подкладывается маленький
заглушечный объект. Это совместимость с разными версиями MinGW, а не часть
моста.

## 4. Состав релиза

В `builds/ghostline-<версия>/` лежат только файлы, нужные внешнему
потребителю и оператору:

| Файл | Назначение |
|---|---|
| `ghostline-agent.exe` | Высокоуровневый агент: запуск, вход, команды, мир |
| `ghostline-launcher.exe` | Ручной запуск и меню режимов |
| `ghostline.ini` | Настройки лаунчера |
| `INSTRUCTIONS.md` | Пошаговая инструкция оператора |
| `error-catalog.md` | Справочник кодов `ERR-GL-*` с причинами и действиями |
| `README.md` | Краткое описание релиза (генерируется) |
| `BUILD-INFO.txt` | Машиночитаемые сведения о сборке |
| `SHA256SUMS.txt` | Контрольные суммы файлов |

`ghostline-ctl.exe`, `ghostline-probe.exe`, `ghostline-loader-x86.exe` и
`ghostline_adapter_x86.dll` **встроены** в агент и лаунчер и раскладываются в
приватный временный каталог при запуске. Отдельно их класть не нужно.

`BUILD-INFO.txt` содержит:

```text
name, purpose, version, date, git_rev, git_dirty,
rust_target_adapter, rust_target_cli, rust_target_launcher, rust_target_agent,
windows_target, manifest, manifest_sha256, manifest_files, files, embedded
```

`SHA256SUMS.txt` покрывает `ghostline-agent.exe`, `ghostline-launcher.exe`,
`INSTRUCTIONS.md`, `error-catalog.md`, `ghostline.ini` и `README.md`. Метаданные
`BUILD-INFO.txt` и `SHA256SUMS.txt` не входят в манифест, иначе он ссылался бы
на самого себя.

## 5. Версионирование

* Версия — `A.B.C`, единственный источник — `version` в корневом
  `Cargo.toml`.
* Каждый новый релиз увеличивает `C` (патч).
* Скрипт не придумывает номер и отвергает версию не в формате `A.B.C`.
* Версия cargo и версия релиза совпадают всегда.
* Несовместимое изменение бинарного формата повышает версию протокола, а не
  только патч релиза.

Текущая версия — `0.1.237`.

## 6. Проверка перед выпуском

```bash
cargo test --workspace
cargo check --workspace --all-targets
cargo check --workspace --target i686-pc-windows-gnu
cargo check --workspace --target x86_64-pc-windows-gnu
./scripts/build-windows.sh --self-test
./scripts/build-windows.sh
```

Что проверяет сам скрипт:

* версия читается и имеет формат `A.B.C`;
* все обязательные инструменты доступны;
* каждый файл из `SHA256SUMS.txt` существует и совпадает по хэшу;
* ZIP открывается и проходит `unzip -tq`;
* в `BUILD-INFO.txt` перечислены все файлы релиза.

После сборки полезно вручную проверить:

* `ghostline-agent.exe --help` и `ghostline-launcher.exe` запускаются;
* в `README.md` релиза версия совпадает с `Cargo.toml`;
* архив содержит ровно ожидаемые файлы;
* `INSTRUCTIONS.md` соответствует текущему поведению.

## 7. Ручной прогон

Релиз переносится на Windows-машину с клиентом, распаковывается в отдельный
каталог и запускается из него. `ghostline.ini` и `logs/` берутся относительно
лаунчера. Запуск из архива или чужого каталога оставит настройки и журналы не
там.

Журналы прогона:

```text
logs/run-<дата-время>.log
logs/watch-<дата-время>.log
logs/ghostline-adapter-<PID-l2>.log
```

Для агента:

```text
<log_dir>/ghostline-agent.log
<log_dir>/session-<id>/ghostline-adapter-<pid>.log
<log_dir>/session-<id>/scan_complete.flag
```

Возвращённые журналы распаковываются в `runs/ghostline-<версия>/`. Каталог
`runs/` не участвует в сборке и не очищается вместе с `builds/`.

## 8. Диагностика сборки

| Симптом | Причина | Действие |
|---|---|---|
| `cargo not found` | Cargo не в PATH | Добавить `$CARGO_HOME/bin` |
| `i686-w64-mingw32-gcc not found` | Нет 32-битного MinGW | Установить `mingw-w64-i686-gcc` |
| `x86_64-w64-mingw32-gcc not found` | Нет 64-битного MinGW | Установить пакет или собирать на Windows |
| `_Unwind_Resume` | Несовместимый MinGW | Скрипт подставит заглушку; проверить версию GCC |
| Версия отвергнута | Не `A.B.C` | Исправить `Cargo.toml` |
| Манифест не сходится | Файл изменён после подсчёта | Пересобрать, не править релиз вручную |
| ZIP не проходит | Обрыв записи | Повторить сборку с чистым `builds/` |

## 9. Связанные документы

* [Инструкция релиза](../../packaging/INSTRUCTIONS.md) — для оператора.
* [Диагностика](07-diagnostics-and-signatures.md) — разбор журналов.
* [Требования](../requirements.md) — критерии выпуска.
