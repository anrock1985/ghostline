# Документация ghostline

[Имена файлов и идентификаторы](requirements/infrastructure/naming.md) · [Протокол выполнения плана](requirements/integration/plan-execution.md) · [Цикл выпуска](release-cycle.md) · [Решения по результатам прогона](requirements/integration/plan-execution.md#5-выбрать-следующее-действие) · [Иконка приложения](branding/README.md)

[Планы и статус этапов](plans/README.md) · [Инструкция оператора](ghostline/INSTRUCTIONS.md) · [Материалы проверок](ghostline/results/README.md)

Выберите раздел по задаче. Документация моста и внешнего приложения ведётся в Ghostline. Справочники протоколов и источников общие с Eidolon.

| Каталог | Для кого | О чём |
|---|---|---|
| [Архитектура](architecture/README.md) | Разработчики обоих проектов | Компоненты, [доставка событий](architecture/implementation.md#доставка-событий), восстановление и границы результата |
| [Модули](../crates/README.md) | Разработчик Ghostline | Исходники, владелец каждого состояния, тесты и инварианты |
| [`ghostline`](ghostline/README.md) | Разработчик моста | Низкоуровневое устройство: подключение к клиенту, канал, диагностика, сборка |
| [`external`](external/README.md) | Разработчик внешнего приложения | Управляющий протокол, модель мира, команды, примеры интеграции, эксплуатация |
| [`mechanics`](mechanics/README.md) | Разработчик игровых механик | Рабочие исследования, открытые вопросы и результаты проверок Interlude |
| [Обмен документацией](sync/README.md) | Авторы общих материалов | Предпросмотр, перенос и разбор конфликтов |
| [Внешние источники](sources/README.md) | Разработчики обоих проектов | Местный каталог. Боты, серверы, протоколы, геодата, статьи и инструменты |
| [Протоколы Lineage II](protocol/README.md) | Разработчики обоих проектов | Login и Game, [профили хроник](protocol/client-reference/16-protocol-profiles.md), [поля и события](protocol/client-reference/offline/README.md), [покрытие Interlude](protocol/ghostline/interlude-coverage.md) |

## Действующие реестры

| Реестр | Назначение |
|---|---|
| [Благодарности](attributions/README.md) | Учёт фактически использованных решений и кода |
| [Требования](requirements/README.md) | Критерии приёмки и требования к мосту |
| [Цикл выпуска Windows-релиза](release-cycle.md) | Общий порядок для Eidolon и Ghostline, проверка ZIP, приёмка и возврат журналов. [Сборка Ghostline](ghostline/06-build-release.md) |
| [Межпроектные задачи](exchange/README.md) | [Очередь](exchange/INDEX.md), ответы, выпуски и действия автора |
| [Инварианты](../INVARIANTS.md) | Гарантии моста и их проверки; ведут к определениям рядом с исходниками и тестами |
| [Справочник ошибок](error-catalog.md) | Постоянные коды `ERR-GL-*`: значение, влияние, причина и действия |
| [Инструкция к Windows-релизу](ghostline/INSTRUCTIONS.md) | Пошаговый прогон и разбор проблем для оператора |

[Указатель обращений](interface-requests.md) · [Обзор открытых реализаций](open-bot-implementations.md) · [Проверка стенда](../tools/README.md)

## По задаче

| Вопрос | Где искать |
|---|---|
| Что требуется от моста и как его принимают? | [Требования](requirements/README.md), включая [сеансы наблюдения и результаты проверок](requirements/infrastructure/README.md#requirement-infra-test-01) |
| Как расширяем покрытие механик Interlude? | [Планы Ghostline](plans/README.md) · [Покрытие LS [x10]](mechanics/coverage.md) · [Переходы к разделам по прежнему адресу](interlude-implementation-plan.md) |
| Где искать исходники открытых ботов и смежных проектов? | [По задачам](sources/01-bots.md) и [по языку и полноте протокола](sources/03-projects.md) |
| Где ведётся разбор проблемы с движением? | [Движение](mechanics/movement/README.md) и [рабочий журнал GL-IG-11](mechanics/movement/gl-ig-11-position-after-move.md) |
| На что может рассчитывать внешний клиент? | [Управляющий протокол](external/03-control-protocol.md) и [CLI](../crates/ghostline-ctl/README.md) |
| Как устроен низкоуровневый канал? | [Спецификация IPC v1](ghostline/04-ipc-v1.md) |
| Как управляет клиентом внешнее приложение? | [Руководство по интеграции](external/06-integration-guide.md) и [управляющий протокол](external/03-control-protocol.md) |
| Какие гарантии проверить при правке? | [Реестр инвариантов](../INVARIANTS.md) |
| Как собрать и проверить релиз на Windows? | [Общий цикл выпуска](release-cycle.md), [проверки и сборка Ghostline](ghostline/06-build-release.md) и [инструкция к релизу](ghostline/INSTRUCTIONS.md) |
| Что означает код ошибки и что делать? | [Справочник ошибок](error-catalog.md) |
| Не хватает возможности во внешнем интерфейсе? | [Реестр запросов](exchange/README.md) и [требование об обратной связи](requirements/integration/README.md#requirement-int-exchange-01) |
| Что перечитать после обновления Ghostline? | Ответы и действия автора в [карточках задач](exchange/README.md) |
| Что проверено на Windows и какие ограничения остались? | [Паспорт клиента и приёмка канала](ghostline/09-channel-acceptance.md) · [Реестр Interlude](interlude-coverage.md) · [Исследования](protocol/research/README.md) |

Перед публикацией журнала или дампа применяют [требование к диагностическим
данным](requirements/project/README.md#requirement-gl-diag-02).
