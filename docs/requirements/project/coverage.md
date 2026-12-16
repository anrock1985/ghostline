# Покрытие требований Ghostline

[Требования проекта](README.md) · [Общие правила](../integration/coverage.md) · [Очередь](../../plans/README.md) · [Как фиксировать доказательства](../integration/plan-execution.md#8-запись-для-продолжения-работы)

Владелец — Ghostline. У каждой строки указан основной план или пробел в планировании. Ссылки сокращены на префикс `REQUIREMENT-`. Привязка обозначает место проверки, а не готовность функции. Для зачёта нужны результаты в соответствующей итерации. Постоянные правила проверяются в каждом затронутом выпуске или изменении.

| Требования | Основная проверка | Объём и незакрытая граница |
|---|---|---|
| [GL-IG-12](README.md#requirement-gl-ig-12) | [PLAN-0002](../../plans/done/00-02-client-channel/README.md) | Принят локальный канал. Не доказывает игровой эффект |
| [GL-PLATFORM-01](README.md#requirement-gl-platform-01), [GL-IG-01](README.md#requirement-gl-ig-01), [GL-IG-02](README.md#requirement-gl-ig-02), [GL-SESSION-01](README.md#requirement-gl-session-01), [GL-IG-03](README.md#requirement-gl-ig-03), [GL-IG-06](README.md#requirement-gl-ig-06), [GL-IG-09](README.md#requirement-gl-ig-09), [GL-IG-10](README.md#requirement-gl-ig-10) | [PLAN-0004](../../plans/01-02-ig-acceptance/README.md) | Окно, адресат и изоляция. Масштабирование требует отдельной серии на Windows |
| [GL-PROTOCOL-03](README.md#requirement-gl-protocol-03), [GL-AGENT-01](README.md#requirement-gl-agent-01), [GL-ARCH-05](README.md#requirement-gl-arch-05) | [PLAN-0004](../../plans/01-02-ig-acceptance/README.md) | Возможности контракта, вход, ответы и отказы. Сверить с журналом потребителя |
| [GL-PROTOCOL-01](README.md#requirement-gl-protocol-01), [GL-PROTOCOL-02](README.md#requirement-gl-protocol-02), [GL-COVERAGE-01](README.md#requirement-gl-coverage-01) | [PLAN-0004](../../plans/01-02-ig-acceptance/README.md) | В плане только профиль Interlude. Для других сборок и полного покрытия отдельный план не назначен |
| [GL-PERF-01](README.md#requirement-gl-perf-01) | [GPLAN-0001](../../plans/01-03-performance/README.md) | Часть оптимизаций реализована и проверена автотестами; замеры и целевые нагрузки на Windows не подтверждены |
| [GL-DIAG-01](README.md#requirement-gl-diag-01), [GL-DIAG-02](README.md#requirement-gl-diag-02) | [PLAN-0004](../../plans/01-02-ig-acceptance/README.md) | [Полнота диагностики](../../exchange/TASK-EID-0010.md), [потери событий](../../exchange/TASK-EID-0001.md) и [замеры ресурсов по попыткам](../../exchange/TASK-EID-0021.md) |
| [GL-DOC-03](README.md#requirement-gl-doc-03), [GL-DOC-05](README.md#requirement-gl-doc-05), [GL-DOC-06](README.md#requirement-gl-doc-06), [GL-DOC-07](README.md#requirement-gl-doc-07) | Постоянно | Инструкции, комплект, инварианты и приёмка из меню |
