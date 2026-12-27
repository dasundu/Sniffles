// Draws the app icon from the mascot. Run after changing Mascot.cs: dotnet run --project tools/IconMaker <out.ico> [preview.png]
using System.IO;
using System.Windows;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using Sniffles.App;

internal static class Program
{
    [STAThread]
    private static void Main(string[] args)
    {
        int[] sizes = [16, 20, 24, 32, 40, 48, 64, 128, 256];
        var images = sizes.Select(size => Png(Render(size))).ToArray();
        using (var ico = new BinaryWriter(File.Create(args[0])))
        {
            ico.Write((ushort)0); ico.Write((ushort)1); ico.Write((ushort)sizes.Length);
            var offset = 6 + 16 * sizes.Length;
            for (var i = 0; i < sizes.Length; i++)
            {
                ico.Write((byte)sizes[i]); ico.Write((byte)sizes[i]); // 256 wraps to 0, which is how the format spells it
                ico.Write((ushort)0); ico.Write((ushort)1); ico.Write((ushort)32);
                ico.Write(images[i].Length); ico.Write(offset);
                offset += images[i].Length;
            }
            foreach (var image in images) ico.Write(image);
        }
        if (args.Length > 1) File.WriteAllBytes(args[1], Png(Preview(sizes)));
    }

    private static BitmapSource Render(int size) => Paint(size, size, dc =>
    {
        dc.PushTransform(new ScaleTransform(size / 100.0, size / 100.0));
        Mascot.Draw(dc, Mood.Idle, 0, thermometer: size >= 48, bold: size < 40);
    });

    /// <summary>Every size on light and dark, then every mood.</summary>
    private static BitmapSource Preview(int[] sizes) => Paint(900, 760, dc =>
    {
        dc.DrawRectangle(Brushes.White, null, new Rect(0, 0, 900, 280));
        dc.DrawRectangle(new SolidColorBrush(Color.FromRgb(0x20, 0x20, 0x20)), null, new Rect(0, 280, 900, 480));
        foreach (var top in new[] { 12, 292 })
        {
            double x = 12;
            foreach (var size in sizes) { dc.DrawImage(Render(size), new Rect(x, top, size, size)); x += size + 12; }
        }
        foreach (var mood in Enum.GetValues<Mood>())
        {
            dc.PushTransform(new TranslateTransform(12 + 175 * (int)mood, 570));
            dc.PushTransform(new ScaleTransform(1.6, 1.6));
            Mascot.Draw(dc, mood, mood == Mood.Scanning ? 0.7 : 0, mood == Mood.Sick);
            dc.Pop(); dc.Pop();
        }
    });

    private static BitmapSource Paint(int width, int height, Action<DrawingContext> draw)
    {
        var visual = new DrawingVisual();
        using (var dc = visual.RenderOpen()) draw(dc);
        var bitmap = new RenderTargetBitmap(width, height, 96, 96, PixelFormats.Pbgra32);
        bitmap.Render(visual);
        return bitmap;
    }

    private static byte[] Png(BitmapSource image)
    {
        var encoder = new PngBitmapEncoder();
        encoder.Frames.Add(BitmapFrame.Create(image));
        using var stream = new MemoryStream();
        encoder.Save(stream);
        return stream.ToArray();
    }
}
