# Каталог открытых реализаций ботов Lineage II

Указатель на исходники для будущих исследований Ghostline: от наблюдения
мира и игрового протокола до сценариев боя, навигации и операторского
интерфейса. Начальная подборка собрана из [архива Ghostline](archive/research/31-lineage2-bot-implementations.md)
и `docs/research/03-projects.md` в репозитории Eidolon.
Доступность репозиториев GitHub проверена 11 декабря 2026 года.

IG работает с запущенным игровым клиентом, OOG реализует собственный
клиент. Указанная хроника относится к исходному проекту; применимость
найденной реализации или формата пакета к LS [x10] проверяется отдельно.
Ссылки на конкретные ревизии в тематических заметках помогают воспроизвести
выводы, если код проектов изменится.

## IG: игровой клиент, модель мира и сценарии

| Проект | Хроника | Что искать в исходниках |
|---|---|---|
| [ciws/L2Bot](https://github.com/ciws/L2Bot) | Interlude | Публикация героя, NPC и эффектов; модель и WPF-панель; команды, боевые сценарии и навигация |
| [k0t9i/L2Bot2.0](https://github.com/k0t9i/L2Bot2.0) | Interlude | Клиентская модель, обмен с внешней панелью, боевые сценарии и геоданные |
| [BudongJW/L2Grinder](https://github.com/BudongJW/L2Grinder) | Interlude | Развитие семейства L2Bot2.0: наблюдения мира, состояния сценария и навигация |
| [xarkes/L2Bot](https://github.com/xarkes/L2Bot) · [разбор автора](https://xark.es/b/making-a-lineage-2-bot) | Classic | Разделение разбора пакетов, модели мира и внешнего управления в небольшом прототипе |
| [Ssttuudd/Rafflesia](https://github.com/Ssttuudd/Rafflesia) | Classic | Модель по пакетам, карта и просмотр кадров, раздельные клиентская и серверная позиции, выбор целей и задачи |
| [rdga1afk/rdga1bot](https://github.com/rdga1afk/rdga1bot) | Kamael | Дерево поведения, навигация с Recast/Detour и текстовый интерфейс |

## OOG, прокси и управление группой

| Проект | Хроника или зависимость | Что искать в исходниках |
|---|---|---|
| [Ariakan79/L2Bot](https://github.com/Ariakan79/L2Bot) | High Five CT2.6 | OOG-модель, игровые команды и сценарии, геоданные, веб-панель и несколько сессий |
| [L2-Net/L2Net](https://github.com/L2-Net/L2Net) | В исследованной OOG-ревизии — High Five | Исторический OOG/прокси-проект: скриптовые события и команды, модель мира, расчёт движения |
| [infinitygamestudioaps/swarmhive](https://github.com/infinitygamestudioaps/swarmhive) | Внешний движок L2Swarm | Координация группы, общие задачи и операторская панель; самостоятельного клиента нет |

## Наблюдение по изображению и управление вводом

| Проект | Что искать |
|---|---|
| [6ftClaud/Lineage-Bot](https://github.com/6ftClaud/Lineage-Bot) | Архивный пример определения цели по изображению окна и реакции через ввод |
| [Namuro/l2-cv-bot](https://github.com/Namuro/l2-cv-bot) | Наблюдение за целью и шкалами персонажа через OpenCV, Gracia Epilogue |
| [domantasalenskas/Lineage2-farming-bot](https://github.com/domantasalenskas/Lineage2-farming-bot) | Сценарий фарма по изображению для Asterios High Five |
| [Sfurors/sfurbot](https://github.com/Sfurors/sfurbot) | Разделение распознавания экрана и конечного автомата сценария |
| [RBianko/botti](https://github.com/RBianko/botti) | Минимальный цикл: состояние HP, поиск цели и действия |
| [dchique/Lineage2-Bot](https://github.com/dchique/Lineage2-Bot) | Выбор цели, подбор добычи и работа с несколькими окнами поддержки |
| [LeshakBanderlog/elpy2](https://github.com/LeshakBanderlog/elpy2) | Небольшой прототип OpenCV с GUI |
| [CkimiHoK/Lineage2_Clicker_Bot](https://github.com/CkimiHoK/Lineage2_Clicker_Bot) | Компактная автоматизация действий через ввод |
| [ko9ma7/L2_CV_Bot](https://github.com/ko9ma7/L2_CV_Bot) · [maaaxim/bot](https://github.com/maaaxim/bot) · [oyajiro/l2bot](https://github.com/oyajiro/l2bot) | Исторические прототипы наблюдения по изображению |
| [AndrewkaUA/l2-opencv-fishing-pixel-bot](https://github.com/AndrewkaUA/l2-opencv-fishing-pixel-bot) | Отдельный сценарий рыбалки по изображению |
| [ellysh/l2bot](https://github.com/ellysh/l2bot) | Исторические AutoIt-сценарии для разных классов персонажей |

## Смежные исходники

Эти проекты полезны для конкретных подсистем, но не являются
самостоятельными открытыми клиентскими ботами.

| Проект | Для чего смотреть |
|---|---|
| [npetrovski/l2js-client](https://github.com/npetrovski/l2js-client) | Библиотека OOG для High Five 268/271/273: кодек, события, команды и модель мира |
| [gigabelka/l2py-highfive-client-l2jmobius](https://github.com/gigabelka/l2py-highfive-client-l2jmobius) | Python-клиент High Five 273 и описание обмена Login/Game |
| [elberacasa/Lineage2Elbera](https://github.com/elberacasa/Lineage2Elbera) | Браузерный клиент и шлюз Interlude для сверки кодека и игровых сценариев |
| [ignaciochemes/L2ex](https://github.com/ignaciochemes/L2ex) | Сервер Interlude: независимая сверка форматов и направления кадров |
| [pmbstyle/L2Solo](https://github.com/pmbstyle/L2Solo) · [Mike-C/L2aCis409botMod](https://github.com/Mike-C/L2aCis409botMod) | Серверные NPC и искусственные игроки: идеи для поведения, отдельно от управления обычным клиентом |
| [l2adrenalinebot/scripts](https://github.com/l2adrenalinebot/scripts) | Открытые сценарии поведения для закрытого движка Adrenaline |

## Связанные исследования

- [Как открытые боты наблюдают позицию и подтверждают подход](ghostline/08-movement-observations.md).
- [Как команды и наблюдения проходят между игровой частью и панелью](archive/research/26-ig-command-interface.md).
- [Локальный канал и синхронизация модели](archive/research/27-ig-local-channel.md).
- В Eidolon: `docs/research/25-ig-bot-observations.md` (модель мира и цель),
  `28-wpf-panel.md` (панель), `29-pathfinding.md` (навигация).
