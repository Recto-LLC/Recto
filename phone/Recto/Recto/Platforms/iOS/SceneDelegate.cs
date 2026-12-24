using Foundation;
using Recto.Shared.Services;

namespace Recto;

/// <summary>
/// The app's window scene. An app built with the iOS 27 SDK must use scenes, or iOS stops it at launch. MAUI's own scene
/// delegate does the work; <c>Info.plist</c>'s <c>UIApplicationSceneManifest</c> names this class.
/// </summary>
[Register("SceneDelegate")]
public class SceneDelegate : MauiUISceneDelegate
{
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
