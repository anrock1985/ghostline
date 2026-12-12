# Инварианты. Проверка таймаута CLI

[Реестр проекта](../../../INVARIANTS.md) · [REQUIREMENT-INFRA-DIAG-01](../../../docs/requirements/infrastructure/README.md#requirement-infra-diag-01) · [Интеграционный тест на Unix](attach_deadline.rs)

## INV-GL-14

| ID | Инвариант |
|---|---|
| [INV-GL-14](#inv-gl-14) | Тест с подменным загрузчиком проверяет два исхода: истёк срок ожидания процесса или процесс завершился успешно, но канал недоступен. В обоих случаях CLI должен завершиться с кодом 1. |
