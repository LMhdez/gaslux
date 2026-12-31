#requires -Version 5.1
param(
    [Parameter(Mandatory)][string]$Runtime,
    [Parameter(Mandatory)][string]$Output
)

$ErrorActionPreference = 'Stop'
$inputPath = (Resolve-Path -LiteralPath $Runtime).Path
$inputDirectory = Split-Path -Parent $inputPath
$scratch = Join-Path (Split-Path -Parent $PSScriptRoot) (".branding-preview-" + [Guid]::NewGuid().ToString("N"))
if ($scratch.StartsWith("$inputDirectory\", [StringComparison]::OrdinalIgnoreCase)) {
    throw 'Preview work directory would be inside the runtime input.'
}
$outputPath = $ExecutionContext.SessionState.Path.GetUnresolvedProviderPathFromPSPath($Output)
if ($outputPath.StartsWith("$inputDirectory\", [StringComparison]::OrdinalIgnoreCase)) {
    throw 'The preview image must be saved outside the runtime input.'
}
$framework = "$env:WINDIR\Microsoft.NET\Framework64\v4.0.30319"
$source = @'
using System;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Markup;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using System.Xml;
using Libertix;

internal static class BrandingPreview
{
    [STAThread]
    private static void Main(string[] args)
    {
        var app = new App();
        app.InitializeComponent(); // Load dictionaries; never run App.OnStartup.
        Libertix.Localization.SetLanguage("en");
        var markup = new XmlDocument();
        markup.Load(args[0]);
        markup.DocumentElement.RemoveAttribute("Class", "http://schemas.microsoft.com/winfx/2006/xaml");
        var window = (Window)XamlReader.Parse(markup.OuterXml);
        if (window.Title != "GASLUX") throw new InvalidDataException("Unexpected window title.");
        var grid = (Grid)window.Content;
        window.Content = null;

        var assembly = typeof(App).Assembly;
        var detection = assembly.GetType("Libertix.Helpers.InstalledLinuxRecoveryDetection", true);
        var noRecovery = detection.GetMethod("None").Invoke(null, null);
        var welcomeType = assembly.GetType("Libertix.Pages.Welcome", true);
        var ctor = welcomeType.GetConstructors(BindingFlags.NonPublic | BindingFlags.Instance)[0];
        var welcome = (Page)ctor.Invoke(new object[] { "en", (Action)(() => {}), (Action)(() => {}),
            (Action<string>)(_ => {}), noRecovery, (Action<object>)(_ => {}) });
        var frame = grid.Children.OfType<Frame>().Single();
        // Render the Welcome content directly instead of starting Frame navigation.
        var content = (UIElement)welcome.Content;
        welcome.Content = null;
        Grid.SetRow(content, Grid.GetRow(frame));
        grid.Children.Add(content);

        var size = new Size(window.Width, window.Height);
        grid.Measure(size);
        grid.Arrange(new Rect(size));
        grid.UpdateLayout();
        var bitmap = new RenderTargetBitmap((int)size.Width, (int)size.Height, 96, 96, PixelFormats.Pbgra32);
        bitmap.Render(grid);
        var encoder = new PngBitmapEncoder();
        encoder.Frames.Add(BitmapFrame.Create(bitmap));
        using (var file = new FileStream(args[1], FileMode.CreateNew)) encoder.Save(file);
        Console.WriteLine("Offscreen WPF client area; XAML title: " + window.Title);
    }
}
'@

try {
    New-Item -ItemType Directory -Path $scratch | Out-Null
    Get-ChildItem -LiteralPath $inputDirectory -Force | Copy-Item -Destination $scratch -Recurse -Force
    $runtimePath = Join-Path $scratch (Split-Path -Leaf $inputPath)
    $stem = Join-Path $scratch 'BrandingPreview'
    [IO.File]::WriteAllText("$stem.cs", $source)
    & "$framework\csc.exe" /nologo /target:exe "/reference:$runtimePath" "/reference:$framework\WPF\PresentationFramework.dll" "/reference:$framework\WPF\PresentationCore.dll" "/reference:$framework\WPF\WindowsBase.dll" "/reference:$framework\System.Xaml.dll" "/out:$stem.exe" "$stem.cs"
    if ($LASTEXITCODE) { throw 'Offscreen render harness did not compile.' }
    Copy-Item -LiteralPath "$runtimePath.config" -Destination "$stem.exe.config"
    & "$stem.exe" (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..\MainWindow.xaml')).Path $outputPath
    if ($LASTEXITCODE) { throw "Offscreen render failed: $LASTEXITCODE." }
} finally {
    if (Test-Path -LiteralPath $scratch) { Remove-Item -LiteralPath $scratch -Recurse -Force }
}
