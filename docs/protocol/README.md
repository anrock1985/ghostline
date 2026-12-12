# Протоколы Lineage II

Справочник Ghostline с согласованными страницами протокола. Если известен пакет, начните с [хроники и направления](#хроники-и-направления). Если известно действие игрока, откройте [предметный указатель](client-reference/offline/README.md) или [сравнение 118 сообщений](client-reference/15-packet-index.md).

| Задача | Куда перейти |
|---|---|
| Понять путь от входа до появления в мире | [Стадии Login и Game](client-reference/offline/login-and-world.md) · [Двусторонний обмен](client-reference/23-bidirectional-protocol.md) |
| Разобрать первую запись | [Курс](guide/README.md) · [Учебный PCAP](guide/training-h5.pcap) · [Полезные данные в hex](guide/training-h5.hex) |
| Проследить изменение модели мира | [Клиент и наблюдения](client-reference/11-client-interface.md) · [Функции](client-reference/offline/18-client-functions.md) · [События](client-reference/offline/19-events.md) · [Воспроизведение](client-reference/offline/20-record-and-replay.md) |
| Проверить серверную трактовку | [L2J и aCis](client-reference/21-l2j-server.md) · [Регистрация, поля и идентификаторы](client-reference/offline/l2j-server/README.md) · [Семейства серверов](research/22-l2j-forks.md) |
| Сопоставить движение, высоту и видимость | [Движение и геодата](client-reference/30-movement-and-geodata.md) · [Прямая видимость](client-reference/32-line-of-sight.md) · [Наблюдения LS](ghostline/gl-ig-11-position-after-move.md) |
| Найти применение в проектах | [Сравнение декодеров Interlude](research/interlude-decoders.md) · [Eidolon](eidolon/README.md) · [Ghostline](ghostline/README.md) · [Что подтверждено на LS](ghostline/interlude-coverage.md) |
| Проверить происхождение | [Исследования](research/README.md) · [Внешние источники](../sources/README.md) · [Полное оглавление справочника](client-reference/README.md) |

## Хроники и направления

| Семейство | Что есть локально |
|---|---|
| Interlude | [Описание клиента](client-reference/12-interlude.md), [карточки и схемы](client-reference/offline/interlude/README.md), [реестр Mobius 746](client-reference/offline/mobius/CT_0_Interlude.tsv), [историческая таблица 746](client-reference/offline/historical/746-game-packets.tsv) |
| High Five | [Описание клиента](client-reference/13-high-five.md), [каталог кодеков](client-reference/offline/high-five/catalog.md), [покрытие и ограничения](client-reference/offline/high-five/coverage.md), [профиль Mobius 267, 268, 271, 273](client-reference/offline/mobius/CT_2.6_HighFive.tsv) |
| C1, C4 и другие ранние версии | [Таблицы 419, 660, 709, 746, 851 и границы атрибуции](client-reference/offline/historical/README.md) · [Словари L2PHX](client-reference/24-l2phx.md) |
| Epilogue, более поздние основные ветки, Classic, Essence | [Обзор различий](client-reference/14-other-clients.md) · [33 профиля Mobius](client-reference/16-protocol-profiles.md) · [Реестры](client-reference/offline/mobius/README.md) · [Форматы серверных полей](client-reference/offline/mobius-fields/README.md) |

**Ключ поиска** включает проект и сборку, хронику и ревизию, соединение Login или Game, стадию сессии, направление, опкод и при наличии подтип. В таблицах К→С, C→S и C2S обозначают сообщение клиента серверу. С→К, S→C и S2C обозначают ответ или самостоятельное событие сервера. Внешне похожие кириллические и латинские буквы различаются при поиске.

Одна ревизия может встречаться в нескольких ветках. Так, 286 встречается в трёх профилях из [таблицы ревизий](client-reference/16-protocol-profiles.md). Список допустимых значений в настройках эмулятора описывает его конфигурацию. Для утверждения о конкретном сервере нужна отдельная проверка.

## От команды до результата

1. **Соединение.** Авторизация и выбор мира относятся к LoginServer. Затем клиент открывает соединение с GameServer. Выбор персонажа ещё относится ко входу пользователя, хотя идёт уже по игровому соединению. Именно поэтому в [кодеке Ghostline](ghostline/05-l2-codec.md) часть игровых сообщений возвращается как события входа.
2. **Кадр.** Один фрагмент TCP может содержать часть сообщения или несколько сразу. Разбирайте отдельно каждый поток, проверяйте полную длину и различайте сетевое представление, открытый кадр и тело без заголовка. [Как читать границы](guide/03-wire.md).
3. **Значение.** Например, в рассмотренных профилях `04` может означать список серверов на входе, действие клиента в мире Interlude или входящий `UserInfo`. Сначала выберите пространство имён. [Разбор по стадиям](client-reference/offline/login-and-world.md) · [Карточки Interlude](client-reference/offline/interlude/04-pyph-game-message-catalog.md).
4. **Эффект.** В [управляющем канале](ghostline/03-control-protocol.md) подтверждение команды означает её передачу. Для движения различайте намерение, объявленное сервером назначение и наблюдаемую позицию. В [разборе движения](ghostline/08-movement-observations.md) показано, почему начало пути нельзя считать прибытием.

## Как проверить расхождение

Установите, что именно сравнивается. В [профилях Mobius](client-reference/offline/mobius-fields/README.md) Interlude и High Five имеют один формат записи `DeleteObject`. В других описаниях из [учебного сравнения](guide/07-packet-integration.md) состав полей различается. Записывайте обе версии с источником. Ветка кода, условие, цикл или делегирование могут менять фактическую длину. Сверяйте запись с декодером того же профиля.

Отдельно фиксируйте факт регистрации сообщения, известность структуры, успешный разбор записи, применение события моделью и наблюдение результата команды на стенде. Например, [реестр LS](ghostline/interlude-coverage.md) отделяет ручной прогон от проверки внешнего управления и перечисляет кадры с неизвестной разметкой. Реализация сервера L2CAT проектам недоступна.

[Как обновить справочник](maintenance.md) · [Инварианты](INVARIANTS.md)
