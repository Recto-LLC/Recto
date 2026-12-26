using System;
using Microsoft.Maui.Storage;
using Recto.Shared.Services;

namespace Recto.Services;

/// <summary>The picked look, in the app's ordinary preferences: it is no secret and decides nothing but colours. A store
/// that cannot be read or written leaves the app in its first look.</summary>
public sealed class MauiLookStore : ILookStore
{
    private const string Key = "recto.look";

    public string? Read()
    {
        try
        {
            return Preferences.Default.Get<string?>(Key, null);
        }
        catch (Exception)
        {
            return null;
        }
    }

    public void Write(string look)
    {
        try
        {
            Preferences.Default.Set(Key, look);
        }
        catch (Exception)
        {
            // Kept for this run only.
        }
    }
}
