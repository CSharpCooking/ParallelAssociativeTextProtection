# ParallelAssociativeTextProtection — шестнадцатеричная версия

Параллельный модуль выборочной ассоциативной защиты текстовых данных.
Фрагменты текста, совпавшие с регулярным выражением, скрываются ассоциативной
защитой на **шестнадцатеричных кодовых представлениях**, остальной текст
хранится открыто. Результат — JSON-контейнер `[{ IsPrivateText, Id, Text }]`.

## Что изменилось по сравнению с предыдущей (десятичной) версией

| | Было (десятичная версия) | Стало (hex16) |
|---|---|---|
| Кодирование байта | 3 десятичные цифры, 10 эталонов | 2 полубайта (0..F), 16 эталонов |
| Эталон | 9n−12 бит (936 при n = 36) | 258 бит |
| Байт в контейнере | 351 байт | 66 байт (в 5,3 раза меньше) |
| Ключ | случайный при каждом запуске, не сохраняется | дихотомический алгоритм, файл ключа JSON |
| Контейнер | гамма Mersenne Twister | `RandomNumberGenerator` (CSPRNG) |
| Перемешивание фрагментов | порядок `ConcurrentBag` | `RandomNumberGenerator.Shuffle` |
| Платформа | .NET Framework 4.8, только Windows | .NET 8, кроссплатформенно |

Исправлено: `AssociativeStream.Read` теперь учитывает `offset` и возвращает число
прочитанных байт; `Flush` пробрасывается во внутренний поток; обрезанный
контейнер даёт `EndOfStreamException`.

Алгоритм перенесён из LINQPad-прототипа. В прототипе при построении
ключа вектор сравнивался с нулевым вектором другой длины (264 бита против 258),
а `BitVector` учитывает длину при сравнении, поэтому условие никогда не
выполнялось и дерево вырождалось в «один против всех». Здесь проверка идёт через
`CountSetBits() == 0`, и маски получаются сбалансированными (обычно 3–6 позиций на эталон).

## Структура

```
src/AssociativeProtection/              библиотека: эталоны 0..F, алгоритм, ключ, поток
  HexEtalons.cs                         16 эталонов по 258 бит
  AssociativeCodec.cs                   генерация ключа, Hide/Disclose полубайтов и байтов
  ProtectionKeyFile.cs                  сохранение и загрузка ключа (JSON)
  AssociativeStream.cs                  декоратор Stream
src/ParallelAssociativeTextProtection/  консольное приложение
  TextProtector.cs                      разбиение на блоки, regex, Parallel, JSON
  Program.cs                            команды keygen / protect / restore / демо
tests/AssociativeProtection.Tests/      xUnit-тесты
  TestData/                             текст О. Селянкина «Когда труба зовёт» для проверки на большом объёме
```

## Сборка и запуск

Нужен .NET SDK 8.

```bash
dotnet build -c Release
dotnet test -c Release

# демо: создаёт ключ, защищает пример текста, восстанавливает с ключом из файла
dotnet run -c Release --project src/ParallelAssociativeTextProtection

dotnet run --project src/ParallelAssociativeTextProtection -- keygen  --key key.json
dotnet run --project src/ParallelAssociativeTextProtection -- protect --key key.json --in text.txt --out protected.json --regex "\d+" --block-size 7
dotnet run --project src/ParallelAssociativeTextProtection -- restore --key key.json --in protected.json --out restored.txt
```

Тест `LargeTextTests` защищает в книге все слова, оканчивающиеся на «!»
(`\w+!`, 394 слова), при размере блока 7 и 1000, и проверяет: число закрытых
фрагментов, отсутствие этих слов в открытом JSON и точное восстановление текста
с ключом из файла.

Файл ключа — секрет. Восстановление с чужим ключом не выдаёт ошибку, а даёт
бессмысленный текст: при дихотомических масках любой контейнер распознаётся
как какой-то эталон.

Зависимость: NuGet-пакет `BitVector` 0.0.1 (MIT), как в прототипе.
