# 10. Первый живой прогон: наблюдение потока через in-process хук

Практическое руководство для проверки, что хук в `Engine.dll` действительно
снимает **plaintext L2** и что база/адреса тел определены верно. Это ответ на
главный вопрос этапа: до первого прогона нельзя ни писать путь `SendPacket`, ни
снимать раскладку `FOutBunch` — сначала надо убедиться, что слой выбран
правильно.

Прогон **ничего не меняет в игре**: `ghostline-probe watch` только читает канал
([`INV-GL-24`](../../crates/ghostline-probe/src/INVARIANTS.md#inv-gl-24)). Вмешательство ограничено установкой самого хука.

## 1. Что понадобится

- Windows-хост с запущенным `l2.exe` (клиент с сервера LS [x10]), вошедшим в мир.
- Готовый комплект из `builds/stage1-windows/<версия>/` (сборка —
  `bash scripts/build-windows.sh`, см. `01`). В нём лежат:
  - `ghostline-ctl.exe`, `ghostline-loader-x86.exe`, `ghostline_adapter_x86.dll`;
  - `ghostline-probe.exe`;
  - пусковой файл `run-stage1.cmd` (двойной щелчок делает шаги 1–4 ниже сам) и
    подробная инструкция `INSTRUCTIONS.md`.
- Права администратора на хосте (инжект в чужой процесс).

Быстрый путь — двойной щелчок по `run-stage1.cmd`: он сам поднимет права,
найдёт PID, поставит хук, дождётся Enter, включит наблюдение и сохранит журнал
прогона и дамп в `logs\`. Ручные шаги ниже — для контроля или нестандартных
параметров.

## 2. Порядок действий

Все команды запускаются рядом с исполняемыми файлами комплекта (или с полными
путями).

1. **Узнать PID и готовность процесса.**

   ```text
   ghostline-ctl.exe status --process l2.exe
   ```

   Ожидается `pid=<N>`, `pipe_ready=0` до инжекта.

2. **Инжект адаптера с игровым бэкендом.**

   ```text
   ghostline-ctl.exe attach --pid <N> --backend engine_packet
   ```

   Ожидается `status=ok`, `arch=x86`, `hwnd=...`, `pipe=...`, `pipe_ready`
   становится доступным. Если печатается ошибка — смотрите раздел 5.

3. **Войти в мир** (если ещё не вошли) и выполнить **несколько разноплановых
   действий**: пройтись шагом, открыть инвентарь, ударить NPC, сменить локацию.
   Каждое действие меняет и отправляемый, и принимаемый поток.

4. **Наблюдать поток.**

   ```text
   ghostline-probe.exe watch --pid <N> --duration-ms 60000 --json --dump watch-N.log
   ```

   Сводка печатается по окончании. Удобно совмещать с п. 3: сначала запустить
   наблюдение, затем ходить по миру. Флаг `--json` даёт машинно-читаемый отчёт:
   пусковой файл `run-stage1.cmd` разбирает его и сам выносит итог приёмки
   (см. раздел 4.1).

5. **Забрать два артефакта** для разбора:
   - `logs\ghostline-adapter-<PID-l2>.log` — лог адаптера (детальная диагностика
     хука); запасная копия — `%TEMP%\ghostline-adapter-<PID-l2>.log`;
   - `watch-<N>.log` — дамп самых байтов пакетов из probe.

## 3. Как читать лог адаптера

Путь: `logs\ghostline-adapter-<pid>.log` рядом с комплектом (адаптер получает
каталог от `ghostline-ctl`); та же запись дублируется в
`%TEMP%\ghostline-adapter-<pid>.log`. Установка пишется один раз, затем
раз в секунду — снимок перехвата.

**Установка хука:**

```text
engine_hook: install begin
engine_hook: profile OK (l2.exe + Engine.dll SHA-256 matched)
engine_hook: l2.exe base = 0x00400000
engine_hook: IAT slot0=0x... slot1=0x...
engine_hook: engine base = 0x00c30000
engine_hook: prologues OK recv=0x... send=0x...
engine_hook: <K> threads suspended for patching
engine_hook: recv hooked trampoline=0x...
engine_hook: send hooked trampoline=0x...
engine_hook: body probe flushnet rva=0x4655e0 addr=0x... trampoline=0x...
engine_hook: body probe sendbunch rva=0x45dde0 addr=0x... trampoline=0x...
engine_hook: body probe readinput rva=0x462e80 addr=0x... trampoline=0x...
engine_hook: body probe tickflush rva=0x46c110 addr=0x... trampoline=0x...
engine_hook: body probe tickdispatch rva=0x46c1e0 addr=0x... trampoline=0x...
engine_hook: engine images in memory (iat base=0x...): 0x...
engine_hook: 1 thread(s) start inside Engine.dll: tid=... start=0x...
engine_hook: IAT recv hooked slot=0x... orig=0x...
engine_hook: install done in <ms> (body probes=<P>, iat hooks=<I>)
```

Сверяем полученную **базу** с известными значениями (будет меняться при каждом
запуске клиента); `IAT slot0` и `slot1` должны указывать внутрь `Engine.dll`.

**Снимок перехвата (раз в секунду):**

```text
hooks: patch now: body recv=<true|false> send=<true|false> iat=<slot>=<true|false>,... probes=<label>=<true|false>,...
hooks: calls: recv=<R> (<r>/s) send=<S> (<s>/s) entries=<E>
hooks: socket IAT: recv=<N> bytes=<B> last=<L> send=<N> bytes=<B> last=<L> select=<N> async=<N>
hooks: body probes: flushnet=<N> sendbunch=<N> readinput=<N> tickflush=<N> tickdispatch=<N>
hooks: stream: assembled_packets=<A> resyncs=<X> sample_store_busy=<B> dt=<t>s
hooks: published: IN=<pi> lost=<li> OUT=<po> lost=<lo>
hooks: last recv: this=0x... data=0x... len=<L>
hooks: last send: this=0x... bunch=0x... merge=<M> tid=<T>
hooks: last <n> samples:
hooks:   #<seq>  IN t=...ms tid=... declared=<D> prefix=<hex>
```

**Установка и разрыв соединения:**

```text
engine_hook: <K> threads suspended for patching
engine_hook: patch verify recv=true send=true
client connected generation=<G> session=<...>
client disconnected read_err=<E> session_ms=<ms>
```

`session_ms` — сколько жило подключение probe. **Малое** `session_ms`
(единицы/десятки мс) означает, что probe оборвался почти сразу: прогон
недействителен, счётчики перехвата могли не успеть набрать ничего, и по
`recv=0` **нельзя** судить о верности адреса тела. Причины обрыва —
транспорт probe (см. [`INV-GL-27`](../../crates/ghostline-probe/src/INVARIANTS.md#inv-gl-27)) или неверный PID. `patch verify ...=false`
означает, что патч не встал или был перезаписан — хук нерабочий.

**Несколько линий диагностики.** Кроме тел `Engine.dll`, адаптер подменяет в
её IAT сокетные импорты `ws2_32!recv/send/select/WSAAsyncSelect`, ставит
зонды на остальные тела-кандидаты (`FlushNet`, `SendBunch`, `ReadInput`,
`TickFlush`, `TickDispatch`), ищет все копии образа по `SizeOfImage` и
перечисляет потоки, стартующие внутри `Engine.dll`. В блоке установки
(`hooks: engine images: ...`) видно, сколько копий `Engine.dll` загружено и
совпадает ли база из IAT с исполняемой. Строка `engine threads:` — **прямое**
доказательство, что образ из IAT исполняется (`start=` каждого потока внутри
`Engine.dll`); если потоков нет, образ по этой базе не работает. У `Engine.dll`
импорты **bound** (`OriginalFirstThunk == 0`), поэтому сокетный слот
отыскивается по значению от `GetProcAddress`, а не по имени. Строка `socket
IAT` показывает сетевой обмен независимо от выбора тел: если `recv` там растёт,
а `calls: recv` — нет, значит выбранное тело не на живом пути. Строка
`body probes:` показывает попадания в каждое тело-кандидат сразу, поэтому
живое направление видно за один прогон; `patch now: ... probes=` подтверждает,
что зонды ещё стоят. `entries=` — число **входов** в детур приёма, включая
пустые вызовы; расхождение `entries` и `recv` означает вызовы с `len<=0`.
Повторная проверка патчей видна в `patch now`: если при установке было
`true`, а в снимке стало `false`, патч сняла защита клиента.

## 4. Итог приёмки и сигналы

### 4.1. Как сценарий выносит вердикт

Отчёт probe (`--json`) и лог адаптера смотрят на разные вещи. Отчёт даёт итог
прогона: `status`, `stop_reason`, `host_pid`, `protocol`/`abi`, `elapsed_ms`,
`connect_ms`, `close_ms`, счётчики `packet_in`/`packet_out`. Пусковой файл
`run-stage1.ps1` сверяет `host_pid`, `protocol` и `abi` с фактическим клиентом и
версией комплекта и применяет таблицу (чистая функция `Get-AcceptanceVerdict`,
[`INV-GL-30`](../../packaging/INVARIANTS.md#inv-gl-30)):

| Условие | Вердикт |
|---|---|
| `status != "ok"`, пропущены обязательные поля, `HelloAck` не получен | Ошибка: приёмка не выполнена |
| `host_pid` не равен искомому PID, `protocol`/`abi` не совпали | Соединение не подтверждено |
| `errors > 0` или `decode_errors > 0`, либо `stop_reason != duration_elapsed` | Прогон неполный |
| Бит `CAP_PACKET_IN`/`CAP_PACKET_OUT` снят | Направление не поддерживается этой сборкой |
| Возможность объявлена, но `packet_in`/`packet_out` = 0 за окно | «Получено 0»: по направлению — провал |
| Всё по времени, PID/версии и дамп подтверждены, оба направления дали байты | Приёмка пройдена |

Функция проверяется на фиксированных данных: `.\run-stage1.ps1 -SelfTest`.

Каждый прогон привязывается к сборке: в начале `logs\run-<...>.log` печатаются
`run_id`, версия/ревизия из `BUILD-INFO.txt` и SHA-256 `ghostline-probe.exe` и
`ghostline_adapter_x86.dll` ([`INV-GL-31`](../../crates/ghostline-adapter/src/INVARIANTS.md#inv-gl-31)). Если `already_attached=1`, хеш файла
на диске **не** описывает уже загруженный экземпляр DLL — это отмечается в
журнале.

### 4.2. Сигналы и что они означают

| Наблюдение | Вывод | Действие |
|---|---|---|
| `session_ms` мало (единицы/десятки мс), probe отпал сразу после `Hello` | Прогон недействителен: наблюдение не началось | Проверить транспорт probe ([`INV-GL-27`](../../crates/ghostline-probe/src/INVARIANTS.md#inv-gl-27)), повторить; по `recv=0` вывод о слое **не делать** |
| `patch verify recv=false`/`send=false` | Патч не встал или перезаписан (античит/промах базы) | Проверить базу и RVA; хук считать нерабочим |
| `recv=0` при подтверждённой живой сессии и активных действиях | Адрес тела приёма неверен либо слой не вызывается | Проверить RVA `ReceivedRawPacket` (`07` §7.3), повторить |
| `recv>0`, но `assembled_packets=0` и `resyncs>0` | Байты не L2-поток (не тот слой, ещё зашифровано) | Разобрать `prefix` сэмпла руками; проверить, что это `[u16 len][opcode]` |
| `assembled_packets>0`, `prefix` выглядит как `len opcode ...` | **Слой верный**: снимаем plaintext приёма | Зафиксировать в [`ls-x10-hooks.md`](ls-x10-hooks.md) |
| `recv_calls>0`, но `published IN=0` | Детур приёма вызывается, кадры до `probe` не доходят | Прислать лог: разобрать кольцо/канал |
| `send>0` | Тело `SendRawBunch` угадано верно, детур вызывается | Раскладка `bunch` — следующий шаг |
| `send=0` при активной отправке | Неверное тело отправки или другой путь исходящих | Проверить RVA `SendRawBunch` |
| `lost>0` | Наблюдения теряются (кольцо занято или кадр не влез) | Сообщить; не критично для вердикта |
| `sample_store_busy>0` | Кольцо диагностики не успевает | Увеличить `SAMPLE_CAPACITY`, не влияет на основное кольцо |
| `error=... profile check failed` | SHA-256 `l2.exe`/`Engine.dll` не совпал с профилем | Обновить хеши в [`ls-x10-hooks.md`](ls-x10-hooks.md), если сборка клиента иная |

Ключевая проверка «это plaintext»: возьмите `prefix` из сэмпла и убедитесь, что
первые два байта — правдоподобная длина (совпадает с числом байт пакета), а
третий — опкод Interlude (`0x01` `MoveBackwardToLocation`, `0x04` `Action`,
`0x38` `Say2`, `0xFE` — расширенный и т. д.). Если это не так — слой не тот.

## 5. Диагностика отказов

- `attach` вернул `ERR-GL-021/022/020/024` — ошибка инжекта; проверьте разрядность
  (клиент x86), права администратора, что `l2.exe` действительно запущен.
- В логе адаптера нет строк `engine_hook:` — `--backend engine_packet` не дошёл до
  адаптера. Проверьте, что `ghostline-ctl attach` передал третий аргумент загрузчику
  (см. `03` §3.3) и что экспорт `GhostlineSetBackend` есть в DLL.
- `profile check failed` — сборка клиента не совпала с зафиксированными хешами;
  это защита от чужого процесса ([`INV-GL-09`](03-injection-and-control-flow.md#inv-gl-09)), а не ошибка логики.
- Probe не открывает пайп (`pipe ... did not become ready`) — адаптер ещё не
  поднял канал; повторите после `attach`.

## 6. Что вернуть в разбор

Минимальный набор для решения о следующем шаге:

1. Строки установки хука из `logs\ghostline-adapter-<pid>.log` (база, IAT, прологи).
2. Несколько секунд снимков `hooks:` — чтобы видеть `recv`/`send`/`assembled`/`resyncs`
   и `published IN/OUT` (накопительные).
3. `watch-<N>.log` — байты `PacketIn`/`PacketOut`.
4. `logs\run-<дата-время>.log` — журнал прогона: версия/ревизия комплекта, SHA-256
   бинарников, итог приёмки.
5. Описание выполненных в игре действий с отметками времени.

По этим данным мы либо подтверждаем слой и переходим к `SendPacket`, либо
уточняем RVA/слой и повторяем прогон.
