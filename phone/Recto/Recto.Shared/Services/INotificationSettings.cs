using System.Threading.Tasks;

namespace Recto.Shared.Services;

/// <summary>What the phone says of this app's notifications.</summary>
public enum NotificationsStatus
{
    /// <summary>The phone could not say, or this build sends for none. Nothing is shown on it.</summary>
    Unknown,

    /// <summary>iOS: the person has not been asked yet.</summary>
    NotAsked,
    On,
    Off,
}

/// <summary>Reads whether this app may show a notification, never asking, and opens the page of Settings where it is
/// switched. A notification is a convenience: no card and no approval depends on the answer.</summary>
public interface INotificationSettings
{
    Task<NotificationsStatus> ReadAsync();

    Task OpenAsync();
}

/// <summary>A host that shows none.</summary>
public sealed class NullNotificationSettings : INotificationSettings
{
    public Task<NotificationsStatus> ReadAsync() => Task.FromResult(NotificationsStatus.Unknown);

    public Task OpenAsync() => Task.CompletedTask;
}
