# 02. Первоисточники и материалы для изучения

[Все источники](README.md) · [Боты по задачам](01-bots.md) · [Сравнение проектов](03-projects.md)

## С чего начать

| Задача | Материалы и границы применения |
|---|---|
| Разобраться в интерфейсе игры | [Интерфейс](https://legacy-lineage2.com/guide/interface.html) и [игровые команды](https://legacy-lineage2.com/guide/commands.html) описывают действия игрока. Для ресурсов конкретной сборки есть [L2Instruments-Public](https://github.com/S-Arkh/L2Instruments-Public/blob/844cbdd470d676e79778e4a506619c47750ddb9a/README.md). |
| Сопоставить функции ботов | [Панель Adrenaline](https://adrenalinebot.com/pages/manuals/adrenaline-bot-interface-overview/), [снимок карты с метками и границами зон](https://adrenalinebot.com/static/landing_new/images/general/sliders/about_bot/slide_1_580_ru.jpg), [настройка зон](https://adrenalinebot.com/en/pages/manuals/setting-up-the-combat-zone-in-adrenaline-bot/), [API](https://adrenalinebot.com/en/api/) и [примеры скриптов](https://github.com/l2adrenalinebot/scripts). Это примеры пользовательских задач. |
| Сравнить серверные реализации | [aCis](https://gitlab.com/Tryskell/acis_public), [L2J GameServer](https://bitbucket.org/l2jserver/l2j-server-game/), [DataPack](https://bitbucket.org/l2jserver/l2j-server-datapack/) и [Mobius](https://l2jmobius.org/). Перед сравнением проверьте хронику и ветку. Реализация конкретного сервера LS неизвестна. |
| Сверить описание старой записи | [Таблица Interlude](https://github.com/yv84/pyph/blob/HEAD/src/l2/packets/packetsInterlude.ini), [описание диссектора Wireshark](https://github.com/eldarkg/lineage2wireshark#readme), [снимок исходников L2PHX](https://github.com/ixkor/l2ph/tree/9d6ceae4b8c649a5a18339cc6fddc726d5633d0a). Совпадение имени сообщения ещё не подтверждает совпадение полей. |
| Проверить маршрут и видимость | [Данные рельефа](https://github.com/rocoder/l2j-geodata), [поиск пути на геодате](https://github.com/k0t9i/L2jGeodataPathFinder) и [Recast/Detour](https://github.com/recastnavigation/recastnavigation). У сетки высот и навигационной сетки разные правила представления проходов. |
| Сравнить алгоритмы | [A*](https://ai.stanford.edu/~nilsson/OnlinePubs-Nils/PublishedPapers/astar.pdf), [D* Lite](https://www.cs.cmu.edu/~maxim/files/dlite_tro05.pdf), [наборы карт Moving AI](https://movingai.com/benchmarks/grids.html) и [результаты GPPC](https://movingai.com/GPPC/results.html). Сравнение на плоских картах нужно дополнить многоуровневыми маршрутами Lineage II. |
| Уточнить условия стенда | [Сайт L2CAT](https://l2cat.net/ru) и [правила](https://l2cat.net/en/rules). Проверяйте условия именно выбранного мира. |

## Ключевые первичные свидетельства для протокольного раздела

* [README l2js-client](https://github.com/npetrovski/l2js-client) прямо заявляет High
  Five 268/271/273, login/game-соединения, packets, криптографию, model мира, команды и
  typed events.
* [PROTOCOL.md l2py-highfive-client-l2jmobius](https://github.com/gigabelka/l2py-highfive-client-l2jmobius/blob/main/docs/PROTOCOL.md)
  описывает High Five 273 и указывает одинаковый wire format для 267/268/271/273, а также
  TCP-сессии, RSA и Blowfish.
* [README Ariakan79/L2Bot](https://github.com/Ariakan79/L2Bot) задаёт High Five CT2.6,
  OOG-подход, несколько подключений и обработку данных сервера.
* [README Lineage2Elbera](https://github.com/elberacasa/Lineage2Elbera) описывает
  Interlude TCP gateway между WebSocket браузера и aCis, а также уже подключённые игровые
  системы.
* [README L2ex](https://github.com/ignaciochemes/L2ex) подтверждает работу с
  неизменённым Interlude-клиентом и указывает login/game TCP серверы.

## Авторские разборы на Хабре

| Источник | Что пригодится проекту | Граница применимости |
|---|---|---|
| [Antharas, «Правильная архитектура MMO эмулятора» (2021)](https://habr.com/ru/articles/550424/) | Объясняет переход от сервера авторизации к игровому серверу и роль обработчиков сообщений. Удобная отправная точка для чтения серверных исходников | Автор разрабатывал эмулятор Prelude of War. Формат каждого сообщения для Interlude и High Five требует отдельной сверки |
| [space2pacman, «Как я синхронизировал скорость персонажа на сервере в Lineage 2 на Node.js» (2024)](https://habr.com/ru/articles/814529/) | Показывает на примере движения, почему персонаж на экране и серверная модель могут достигнуть цели в разное время. Полезный сценарий проверки пакетного IG с дополнительным зрением | Эксперимент относится к Chronicle 1. Численные коэффициенты привязаны к опыту автора |
| [maxeem, «Пишем бота-кликера на Python для Lineage 2» (2018)](https://habr.com/ru/articles/346258/) | Автор показывает, как находил панель цели и оценивал остаток HP по видимой полосе. Пример визуального наблюдения для `REQUIREMENT-EID-IG-02` и будущего `REQUIREMENT-EID-IG-04` | Раскладка интерфейса влияет на результат. Способ выполнения команд в статье применим только к рассматриваемому одноконному варианту |
| [MrStuff88, «Пишем бота-кликера на Kotlin для Lineage 2» (2023)](https://habr.com/ru/articles/711168/) | Второй авторский опыт работы с изображением окна. Позволяет сравнить практические зависимости с Python-вариантом | Статья иллюстрирует работу с клиентским окном. Для оценки сетевого ядра нужны другие источники |

Статья unc1e доступна в библиографии в двух публикациях — [Хабр](https://habr.com/ru/articles/336842/) и [PVSM](https://www.pvsm.ru/zashhita-ot-botov/263063). Это один авторский материал. Подробный разбор и ограничения для разных сборок приведены в Eidolon, `docs/protocol/research/10-packet-resources.md`.

## Источники для ознакомления

- **Геодата.** Автор GeodataConverter заявляет преобразование L2D в L2J и описывает форматы импорта и экспорта. Репозиторий пригодится для сравнения представлений геодаты при разработке навигации. [MrKirill1232/GeodataConverter](https://github.com/MrKirill1232/GeodataConverter)
- **Ревизия протокола.** Статья об инструментах эпохи L2Walker обращает внимание на различие между ревизией, которую поддерживает клиент, и ревизией конкретного сервера. Для профиля LS [x10] обе требуют отдельной проверки. [Lineage2Club, «Ищем Токен и Протокол»](https://lineage2club.ru/token.htm)
- **Форум разработчиков игровых серверов.** [MMO-DEV](https://mmo-dev.info/forums)
