namespace Recto.Shared.Services;

/// <summary>The app's looks. The person picks one in Settings, and nothing outside this phone can: no request, link or
/// server names a look.</summary>
public enum Look
{
    Slate,
    Night,
    Paper,
}

/// <summary>Where the picked look is kept on this phone.</summary>
public interface ILookStore
{
    string? Read();

    void Write(string look);
}

/// <summary>A host that keeps nothing: each start is the first look.</summary>
public sealed class NullLookStore : ILookStore
{
    public string? Read() => null;

    public void Write(string look) { }
}

/// <summary>
/// The look the app is drawn in. A look is a set of values for the names in app.css (themes.css sets those and nothing
/// else), so every page and card is the same page and card in each (hard rule 15.ac).
/// </summary>
public sealed class Appearance(ILookStore store)
{
    private Look? _look;

    public event Action? Changed;

    public Look Look => _look ??= Parse(store.Read());

    /// <summary>The value of the shell's data-look: one of the names above, never the stored text itself.</summary>
    public string Name => NameOf(Look);

    public void Pick(Look look)
    {
        if (!Enum.IsDefined(look) || look == Look) return;
        _look = look;
        store.Write(NameOf(look));
        Changed?.Invoke();
    }

    public static string NameOf(Look look) => look switch
    {
        Look.Night => "night",
        Look.Paper => "paper",
        _ => "slate",
    };

    /// <summary>What was stored, or the first look where it names none.</summary>
    public static Look Parse(string? stored)
        => Enum.GetValues<Look>().FirstOrDefault(look => NameOf(look) == stored);
}
