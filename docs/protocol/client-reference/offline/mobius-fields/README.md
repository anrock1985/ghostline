# Нейтральные схемы S→C Mobius

Офлайн-снимок полей серверных сообщений для 33 профилей Mobius, commit `002f44ff013f8bd3a8ec96912d68d353e041c67d`. Здесь нет Java-исходников, сетевых реализаций, ZIP и исполняемой инфраструктуры: только нормализованные имена сообщений, подтверждённый порядок прямых примитивных записей и явные границы вывода.

- `profiles.tsv`: `profile, message_name, format_id`; 11540 профильных записей.
- `formats.tsv`: `format_id, header, shape, payload_fields_in_observed_write_order`; 1889 исходных форматов, идентифицируемых SHA снимка (разные SHA могут иметь одинаковое нейтральное описание).

Примитивы извлечены только из прямых `buffer.writeByte/Short/Int/Long/Float/Double/String/Bytes/ByteArray`: `u8-or-i8`, `u16-or-i16`, `u32-or-i32`, `u64-or-i64`, `float32`, `float64`, `bytes`, `string`. Ширина знака не выводится без дополнительного контекста. `header=packet-id-written` отдельно фиксирует наблюдаемую запись идентификатора пакета; поля после неё — payload. `branch-present` и `cycle-present` говорят, что порядок/число следующих полей зависит от ветви или цикла; `unknown-or-no-direct-buffer-write` и `no-writeImpl` не подменяются догадками. Вложенные вызовы не разворачиваются автоматически.

Автоматический разбор нашёл хотя бы одну прямую примитивную запись у 1748 из 1889 format_id (92,5%). Это покрытие синтаксических прямых записей, а не доказательство полноты протокола.

## Проверочные форматы старых веток

`CT_0_Interlude` и `CT_2.6_HighFive` ссылаются на одни и те же подтверждённые форматы этих сообщений: `DeleteObject` имеет `packet-id-written`, затем `u32-or-i32:objectId`, `u32-or-i32:0`; `StatusUpdate` имеет `packet-id-written`, затем `u32-or-i32:objectId`, `u32-or-i32:attributes.count`, а в цикле — `u32-or-i32:temp.id`, `u32-or-i32:temp.value`.

Например, чтобы найти `DeleteObject` или `StatusUpdate` в конкретной ветке: `rg -n $'\t(DeleteObject|StatusUpdate)\t' profiles.tsv`; затем соедините `format_id` с `formats.tsv`.
