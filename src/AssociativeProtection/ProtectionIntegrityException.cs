using System.Security.Cryptography;

namespace AssociativeProtection;

/// <summary>
/// Проверка целостности не пройдена: данные изменены, фрагменты переставлены
/// между документами или удалены, либо используется не тот ключ.
/// </summary>
public sealed class ProtectionIntegrityException : CryptographicException
{
    public const string DefaultMessage =
        "Проверка целостности не пройдена: защищённые данные изменены или ключ не подходит.";

    public ProtectionIntegrityException() : base(DefaultMessage) { }
    public ProtectionIntegrityException(string message) : base(message) { }
    public ProtectionIntegrityException(string message, Exception inner) : base(message, inner) { }
}
