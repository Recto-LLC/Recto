using Foundation;
using Recto.Shared.Services;
using UIKit;

namespace Recto;

/// <summary>
/// The app's window scene. An app built with the iOS 27 SDK must use scenes, or iOS stops it at launch. MAUI's own scene
/// delegate does the work; <c>Info.plist</c>'s <c>UIApplicationSceneManifest</c> names this class.
/// </summary>
[Register("SceneDelegate")]
public class SceneDelegate : MauiUISceneDelegate
{
    /// <summary>
    /// The links the app was opened with, if any. This runs at every launch, before the window exists, and an exception
    /// here ends the app. Opened by its icon there is no link, and the list is then null, whatever its type says (build 24
    /// stopped here at every launch). MAUI also guards its sister list against an invalid cast when empty: that too is no link.
    /// </summary>
    public static void OpenedWith(UISceneConnectionOptions? options)
    {
        UIOpenUrlContext[] links;
        try { links = options?.UrlContexts is { } set ? set.ToArray() : []; }
        catch (InvalidCastException) { return; }
        foreach (var link in links) Opened(link.Url);
    }

    /// <summary>
    /// A <c>recto://</c> link iOS opened the app with: from <c>SceneWillConnect</c> when it was closed, from
    /// <c>SceneOpenUrl</c> when it was running (<c>MauiProgram</c>). With scenes, the app delegate's own link method is
    /// never called. A link the parser refuses changes nothing. Always true: it was received, and iOS shows no error.
    /// </summary>
    public static bool Opened(NSUrl? url)
    {
        if (PairDeepLinkParser.TryParse(url?.AbsoluteString) is { } payload) InMemoryPairDeepLinkState.SetGlobal(payload);
        return true;
    }
}
