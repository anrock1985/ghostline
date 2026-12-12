# 03. Открытые проекты ботов Lineage II

Проверено: **28 ноября 2026**. Каталог содержит исходный код клиентских ботов,
библиотек и проектов, из которых можно собрать собственного бота. Он ориентирован на
серверы, где автоматизация явно разрешена. Discord/Telegram-боты, античиты и проекты
без содержательного исходного кода исключены.

## Критерии и порядок

Проекты сгруппированы по основному языку. Внутри каждой группы они отсортированы по
практической перспективности: сначала по недавней содержательной активности, затем по
полноте реализации, качеству архитектуры и кода, ясности поддерживаемой хроники и
пригодности для развития. Размер сообщества служит лишь слабым дополнительным сигналом.

Лицензия, наличие тестов и CI **не участвуют** в оценке. Дата последнего push также не
считается сама по себе доказательством активности: документационный коммит не поднимает
прототип выше развитого проекта. Балл от 1 до 5 — субъективная оценка исходников как
основы сегодня, а не оценка безопасности, законности или совместимости с каждым сервером.

## Реализации сетевого протокола — отдельный приоритетный список

Это не обязательно готовые фарм-боты. Сюда вынесены проекты, где открыто реализованы
login/game TCP, криптография, кодирование пакетов или достаточно большой набор пакетов,
чтобы послужить основой собственной реализации. Раздел особенно важен для Interlude и
High Five.

| Приоритет | Проект | Хроника и протокол | Что реально реализовано | Ограничение |
|---:|---|---|---|---|
| 1 | [npetrovski/l2js-client](https://github.com/npetrovski/l2js-client) | High Five **268, 271, 273** | TypeScript-клиент: login и game connections, RSA/Blowfish, packet streams, входящие/исходящие пакеты, синхронизируемая модель мира, typed events и высокоуровневые команды. Самая полная и аккуратно выделенная клиентская база для H5. | Только подтверждённые H5-версии; особенности конкретного сервера всё равно могут требовать новых пакетов. |
| 2 | [gigabelka/l2py-highfive-client-l2jmobius](https://github.com/gigabelka/l2py-highfive-client-l2jmobius) | High Five **273**; автор указывает одинаковый wire format для **267, 268, 271, 273** | Python-клиент и отдельная спецификация: login→game, токены, RSA без padding, Blowfish ECB, opcode tables, автологин. Хорошая компактная протокольная опора и документация. | Малое сообщество и намного меньший охват игровой модели, чем у l2js-client. Совпадение wire format надо перепроверить захватом на выбранном сервере. |
| 3 | [Ariakan79/L2Bot](https://github.com/Ariakan79/L2Bot) | High Five CT2.6 | Полный OOG-бот с сетевым клиентом, несколькими сессиями, веб-панелью, геодатой и игровой логикой. Практический референс соединения протокола и поведения бота. | Код целенаправленно привязан к High Five/Mobius-окружению; протокольный слой не так изолирован, как в l2js-client. |
| 4 | [elberacasa/Lineage2Elbera](https://github.com/elberacasa/Lineage2Elbera) | Interlude | Активный браузерный клиент и gateway, который переводит WebSocket в Interlude login/game TCP; заявлена работа с aCis для перемещения, боя, инвентаря и NPC. Очень большой современный референс именно Interlude-протокола. | Это браузерный игровой клиент и исследовательский проект, не бот; часть локальных входных данных отсутствует в публичной копии. |
| 5 | [ignaciochemes/L2ex](https://github.com/ignaciochemes/L2ex) | Interlude | Современная серверная реализация login/game протокола на Elixir/OTP, работающая с неизменённым Interlude-клиентом. Полезна для сверки серверной стороны и наборов пакетов. | Серверная сторона не заменяет клиентскую библиотеку; часть поведения ещё развивается. |
| 6 | [ciws/L2Bot](https://github.com/ciws/L2Bot) | Interlude | Качественный in-game бот: клиентский адаптер, чтение состояния, команды, геоданные и pathfinding. Хорошая основа для bot-логики поверх оригинального клиента. | Это не независимая реализация TCP-протокола: он опирается на запущенный клиент. |

### Что брать для нужных хроник

* **High Five:** начать с `l2js-client`; использовать `l2py-highfive-client-l2jmobius`
  как независимую сверку handshake и криптографии; сопоставлять с `Ariakan79/L2Bot`, когда
  нужны готовые bot-сценарии. Подтверждены 267/268/271/273 у Python-проекта и
  268/271/273 у TypeScript-проекта; другие H5-ревизии не следует считать совместимыми
  без packet capture и сверки opcode/структур.
* **Interlude:** сейчас не найдено столь же зрелой самостоятельной open-source
  клиентской библиотеки, как `l2js-client` для H5. Наиболее содержательные основы —
  Interlude TCP gateway в `Lineage2Elbera`, серверные пакеты `L2ex` и готовая
  in-game-логика `ciws/L2Bot`. Для собственного OOG-клиента это означает собрать
  отдельный клиентский слой и валидировать его против выбранного aCis/L2J-сервера.

## Основная классификация по языку

### TypeScript / JavaScript / Node.js

| Оценка | Проект | Поддержка и назначение |
|---:|---|---|
| 5.0 | [npetrovski/l2js-client](https://github.com/npetrovski/l2js-client) | Активная фундаментальная библиотека OOG-клиента High Five 268/271/273; сеть, криптография, packets, сущности, команды и события. |
| 4.3 | [Ariakan79/L2Bot](https://github.com/Ariakan79/L2Bot) | Полный Node.js OOG-бот для High Five CT2.6: до 16 сессий, панель, геоданные, игровые действия. |
| 4.2 | [infinitygamestudioaps/swarmhive](https://github.com/infinitygamestudioaps/swarmhive) | Недавно обновляемый набор управления партией и dashboard для L2Swarm; полноценен в своей нише, но зависит от внешнего движка. |
| 3.0 | [domantasalenskas/Lineage2-farming-bot](https://github.com/domantasalenskas/Lineage2-farming-bot) | Небольшой screen-driven фармер для Asterios High Five; полезен как UI-референс, не как переносимый движок. |
| 2.0 | [l2adrenalinebot/scripts](https://github.com/l2adrenalinebot/scripts) | Открытые сценарии для закрытого Adrenaline; дают идеи поведения, но не собственный клиент. |

### C++ / C / C#

| Оценка | Проект | Поддержка и назначение |
|---:|---|---|
| 5.0 | [ciws/L2Bot](https://github.com/ciws/L2Bot) | Самый цельный свежий in-game бот для Interlude: клиентский модуль, WPF, AI, A* и L2J geodata. Windows/x86 и конкретный клиент — существенное ограничение. |
| 4.1 | [rdga1afk/rdga1bot](https://github.com/rdga1afk/rdga1bot) | Современный C++17 bot для Kamael: behavior tree, Recast/Detour navmesh, TUI. Очень хорош как архитектурный референс, но узок по серверу/хронике. |
| 3.8 | [BudongJW/L2Grinder](https://github.com/BudongJW/L2Grinder) | Развитие семейства L2Bot2.0 для Interlude: AI-состояния, pathfinding, работа внутри клиента. История пока короткая. |
| 3.5 | [xarkes/L2Bot](https://github.com/xarkes/L2Bot) | Базовый in-game бот с локальным IPC; важен как исходная точка нескольких последующих C++-проектов. |
| 3.4 | [k0t9i/L2Bot2.0](https://github.com/k0t9i/L2Bot2.0) | In-game Interlude-бот с combat/delevel AI, named pipes и geodata; полезный предшественник, но развитие заметно замедлилось. |
| 3.0 | [Ssttuudd/Rafflesia](https://github.com/Ssttuudd/Rafflesia) | Classic-клиент: карта, packet viewer, несколько аккаунтов, task XML и выбор целей; проект остановлен, но богат историческими идеями. |
| 2.2 | [Namuro/l2-cv-bot](https://github.com/Namuro/l2-cv-bot) | C++/OpenCV-автоматизация для Gracia Epilogue: target detection, HP/MP/CP, input driver. Старый, но содержательный CV-референс. |
| 1.8 | [vytautasBrundza/L2Helper](https://github.com/vytautasBrundza/L2Helper) | Небольшая C# заготовка без достаточного описания; только для разведки кода. |

### Python

| Оценка | Проект | Поддержка и назначение |
|---:|---|---|
| 4.5 | [gigabelka/l2py-highfive-client-l2jmobius](https://github.com/gigabelka/l2py-highfive-client-l2jmobius) | High Five 273-клиент и подробная спецификация, применимая автором также к 267/268/271. Приоритетен как референс реализации протокола. |
| 3.8 | [Sfurors/sfurbot](https://github.com/Sfurors/sfurbot) | Недавний CV/FSM-бот через Arduino HID; хорошая структура screen-driven автоматизации, требует физического HID и калибровки. |
| 3.0 | [RBianko/botti](https://github.com/RBianko/botti) | Свежий минимальный CV farm-loop: HP, поиск моба и действия. Малый объём ограничивает применимость. |
| 2.8 | [dchique/Lineage2-Bot](https://github.com/dchique/Lineage2-Bot) | OpenCV/AutoHotkey: target, loot, несколько окон саппорта. Удобная простая база UI-подхода. |
| 2.6 | [LeshakBanderlog/elpy2](https://github.com/LeshakBanderlog/elpy2) | Небольшой OpenCV/GUI прототип. |
| 2.5 | [6ftClaud/Lineage-Bot](https://github.com/6ftClaud/Lineage-Bot) | Известный CV/PyAutoGUI пример с combat/death/captcha, но архивный и старый. |
| 2.3 | [CkimiHoK/Lineage2_Clicker_Bot](https://github.com/CkimiHoK/Lineage2_Clicker_Bot) | Компактная clicker-автоматизация. |
| 2.2 | [ko9ma7/L2_CV_Bot](https://github.com/ko9ma7/L2_CV_Bot) | Старый CV-вариант без клиентского адаптера. |
| 2.1 | [maaaxim/bot](https://github.com/maaaxim/bot) | Популярный исторический Python/CV-прототип; источник идей, но не современная основа. |
| 1.8 | [AndrewkaUA/l2-opencv-fishing-pixel-bot](https://github.com/AndrewkaUA/l2-opencv-fishing-pixel-bot) | Узкая автоматизация рыбалки. |
| 1.8 | [oyajiro/l2bot](https://github.com/oyajiro/l2bot) | Ранний CV-эксперимент. |

### AutoIt

| Оценка | Проект | Поддержка и назначение |
|---:|---|---|
| 2.0 | [ellysh/l2bot](https://github.com/ellysh/l2bot) | Большой исторический набор class-specific сценариев и конфигуратора. Значим по объёму, но технология и интерфейсные допущения устарели. |

### Язык недостаточно установлен

| Оценка | Проект | Причина низкого приоритета |
|---:|---|---|
| 1.5 | [dimat94/Lineage2-bot](https://github.com/dimat94/Lineage2-bot) | Заявлена имитация игрока, но мало кода и описания. |
| 1.4 | [FellowCode/Lineage2Bot](https://github.com/FellowCode/Lineage2Bot) | Минимальная публичная заготовка без достаточного описания. |
| 1.0 | [186165429341632004/xarkesn](https://github.com/186165429341632004/xarkesn), [wuhaocn1264/xarkesn](https://github.com/wuhaocn1264/xarkesn) | Малосодержательные форки xarkes/L2Bot, не самостоятельные основы. |

## Серверные проекты и искусственные игроки

Они не управляют обычным клиентом, но полезны, когда нужны официально разрешённые боты
на собственном или локальном сервере.

| Проект | Язык | Хроника | Почему смотреть |
|---|---|---|---|
| [pmbstyle/L2Solo](https://github.com/pmbstyle/L2Solo) | Java | C4 | Активный local-first мир с 1700+ ботами, навигацией и сохранениями; сильная основа серверного AI. |
| [Mike-C/L2aCis409botMod](https://github.com/Mike-C/L2aCis409botMod) | Java | aCis 409 | Свежий мод fake players, торговцев и серверных ботов. |
| [elberacasa/Lineage2Elbera](https://github.com/elberacasa/Lineage2Elbera) | Python/JS | Interlude | Помимо gateway, это полноценный браузерный клиент, полезный для верификации Interlude-сессий. |
| [ignaciochemes/L2ex](https://github.com/ignaciochemes/L2ex) | Elixir | Interlude | Серверная реализация, которая служит протокольной сверкой для неизменённого клиента. |
| [Teravibes/L2-Living-Worlds](https://github.com/Teravibes/L2-Living-Worlds) | — | — | Внешние публикации называют его open-source офлайн-миром с ботами, но GitHub API при проверке вернул 404; в рейтинг не включён. |

## Отдельно: Lineage 2M и другие игры

Они не подходят для Lineage II PC, поэтому вынесены из основного выбора: [Alexandr4702/lineage2m-ocr-automation](https://github.com/Alexandr4702/lineage2m-ocr-automation), [carfans/Lineage2M_Bot](https://github.com/carfans/Lineage2M_Bot), [woody34/L2RBot](https://github.com/woody34/L2RBot) (Lineage 2 Revolution).

## Исключения и границы полноты

Не включены проекты с одним названием без достаточного исходного кода, уведомляющие
Telegram/Discord-боты, таймеры, калькуляторы, античиты и репозитории, ведущие только к
скачиванию бинарников. Не добавлялись методы обхода защит или антикапчи: для разрешающего
ботинг сервера они не нужны и не делают архитектуру лучше.

Поиск делался через GitHub repository search, GitHub topics, README и дерево файлов,
а также веб-поиск по вариантам `Lineage 2 bot`, `Lineage II bot`, `Interlude protocol`,
`High Five protocol`, `OOG`, `TCP client`, `opencv` и `automation`. GitHub не гарантирует
полную индексацию всех старых, удалённых, приватных и плохо названных репозиториев,
поэтому список широк, но не математически исчерпывающий. Подтверждённую совместимость
с конкретным сервером всегда нужно проверять на его тестовой среде: у приватных серверов
нередки собственные opcode, расширенные пакеты и модификации handshake.
