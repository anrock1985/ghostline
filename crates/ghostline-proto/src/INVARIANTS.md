# Инварианты. Кодек IPC v1

[Реестр проекта](../../../INVARIANTS.md) · [REQUIREMENT-INT-CONTRACT-01](../../../docs/requirements/integration/README.md#requirement-int-contract-01) · [Формат кадра](lib.rs) · [Кодек L2](../../../docs/ghostline/05-l2-codec.md)

## INV-GL-01

| ID | Инвариант |
|---|---|
| [INV-GL-01](#inv-gl-01) | Заголовок в little-endian занимает 16 байт, `magic = 0x2501`, `version = 1`. Полезная нагрузка ограничена 65 520 байтами, весь кадр — 65 536 байтами. Ошибкам декодирования соответствуют коды `ERR-GL-001`–`ERR-GL-005`. |

## INV-GL-41

| ID | Инвариант |
|---|---|
| [INV-GL-41](#inv-gl-41) | Спецификация [`docs/ghostline/04-ipc-v1.md`](../../../docs/ghostline/04-ipc-v1.md) и кодек не расходятся: `cargo test -p ghostline-proto` проверяет в документе magic, версии, имя канала, все типы сообщений, флаги пакета, маску способностей, стадии сессии и коды ошибок. Изменение контракта без правки документа или документа без кодека роняет тест. |

## INV-GL-60

| ID | Инвариант |
|---|---|
| [INV-GL-60](#inv-gl-60) | Управляющий протокол `docs/external/03-control-protocol.md` согласован с кодеком вручную: команды `CreateCharacter` (создание персонажа `0x0B`) и `SelectCharacter` (выбор персонажа `0x0D`), события `CharacterList`/`CharacterCreated`/`CharacterTemplates`/`Servers`, запрос состояния `QueryCharacters`/`CharactersAck`, типы `CharacterEntry`/`CharacterTemplate`/`CharacterState`/`CharacterCreationResult`/`ServerEntry`, поле `revision` у `SessionEvent` и `WorldSnapshot`, поле `server_id` у `SessionSummary` и способности `AGENT_CAP_CREATE_CHARACTER` (`0x0040`), `AGENT_CAP_CHARACTER_STATE` (`0x0080`), `AGENT_CAP_SERVER_LIST` (`0x0100`), `AGENT_CAP_ACTOR_CP_CLASS` (`0x4000`) с флагом `CLIENT_FLAG_ACTOR_CP_CLASS` (`0x0010`) и presence-маской полей CP/max CP/класса у `Actor` и `PartyMember`, `AGENT_CAP_ACTOR_POSITION` (`0x8000`) с флагом `CLIENT_FLAG_ACTOR_POSITION` (`0x0020`) и полями `incarnation`/`position_revision`/`position_tick_ms` в конце `Actor`, `AGENT_CAP_STOP_MOVEMENT` (`0x10000`) с командой `StopMovement` (`25`) и событиями `StopMovementRequested` (`11`) / `StopMovementObserved` (`12`), `AGENT_CAP_PARTY_ACTIONS` (`0x20000`) с флагом `CLIENT_FLAG_PARTY_ACTIONS` (`0x0040`), командами `AnswerPartyInvite` (`26`) и кадрами `PartyInvite` (`0x005C`)/`PartyInviteClosed` (`0x005D`)/`PartyActionResult` (`0x005E`), `AGENT_CAP_TARGETED_ACTIONS` (`0x40000`) с флагом `CLIENT_FLAG_TARGETED_ACTIONS` (`0x0080`) и необязательным ожидаемым адресатом `UseSkill`/`UseItem` (`generation`, `object_id`, `incarnation`), статус `TARGET_MISMATCH` (`8`, `ERR-GL-108`) описаны в документе и кодируются `control.rs`. Круговая проверка сериализации покрывает новый вид команды, события и способность; автоматической сверки документа с кодеком для внешнего протокола нет. |

## INV-GL-65

| ID | Инвариант |
|---|---|
| [INV-GL-65](#inv-gl-65) | Коды результата управляющего протокола постоянны: каждому варианту `Status`, кроме `Ok`, сопоставлен уникальный код `ERR-GL-101`–`ERR-GL-108`, а `Status::from_u32(status as u32)` возвращает тот же вариант. При отправке `ControlMessage::with_error_code` подставляет в текст код из числового поля ровно один раз, поэтому кадр и журнал называют ошибку одинаково, а повторный вызов текст не меняет. Все коды описаны в `docs/ghostline/04-ipc-v1.md` §5.1, и `contract_doc_covers_codec_constants` проверяет их наличие в документе. |
