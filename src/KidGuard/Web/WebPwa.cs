using System.Collections.Concurrent;
using System.IO.Compression;
using System.Text;

namespace KidGuard;

/// Static PWA shell served without login: manifest, service worker, icons. Nothing here is state or secret.
/// The service worker does no caching (state and API stay no-store); it only shows pushes and handles clicks.
static class WebPwa
{
    public const string Manifest = """
{"name":"KidGuard","short_name":"KidGuard","description":"Parental controls for this PC","start_url":"/","scope":"/","display":"standalone","orientation":"portrait","background_color":"#F6F7FB","theme_color":"#4F46E5","icons":[{"src":"/icon-192.png","sizes":"192x192","type":"image/png","purpose":"any"},{"src":"/icon-512.png","sizes":"512x512","type":"image/png","purpose":"any"}]}
""";

    /// iOS shows no silent pushes: every push must call showNotification. Payload: {title, body, badge}.
    public const string ServiceWorker = """
self.addEventListener('install',()=>self.skipWaiting());
self.addEventListener('activate',e=>e.waitUntil(self.clients.claim()));
self.addEventListener('push',e=>{
 let d={};try{d=e.data?e.data.json():{}}catch(_){}
 const n=Number.isInteger(d.badge)&&d.badge>0?d.badge:0;
 const badge=self.navigator&&(n>0?self.navigator.setAppBadge&&self.navigator.setAppBadge(n):self.navigator.clearAppBadge&&self.navigator.clearAppBadge());
 e.waitUntil(Promise.all([Promise.resolve(badge).catch(()=>{}),
  self.registration.showNotification(d.title||'KidGuard',{body:d.body||'',icon:'/icon-192.png',badge:'/icon-192.png',tag:d.tag||'kidguard'})]))});
self.addEventListener('notificationclick',e=>{
 e.notification.close();
 e.waitUntil(self.clients.matchAll({type:'window',includeUncontrolled:true}).then(l=>{
  for(const c of l){if('focus' in c)return c.focus()}
  return self.clients.openWindow('/')}))});
// The subscription needs the parent's login to be re-registered, so only resubscribe and tell an open page.
self.addEventListener('pushsubscriptionchange',e=>{
 const o=e.oldSubscription&&e.oldSubscription.options;
 e.waitUntil((o?self.registration.pushManager.subscribe({userVisibleOnly:true,applicationServerKey:o.applicationServerKey}):Promise.resolve(null))
  .then(s=>self.clients.matchAll({type:'window',includeUncontrolled:true}).then(l=>l.forEach(c=>c.postMessage({type:'pushsubscriptionchange',sub:s&&s.toJSON()}))))
  .catch(()=>{}))});
""";

    static readonly ConcurrentDictionary<int, byte[]> icons = new();

    /// Generated once per size at first request: indigo square with a white shield and check mark (matches the page logo).
    public static byte[]? Icon(string path) => path switch
    {
        "/icon-180.png" => icons.GetOrAdd(180, Render),
        "/icon-192.png" => icons.GetOrAdd(192, Render),
        "/icon-512.png" => icons.GetOrAdd(512, Render),
        _ => null
    };

    static readonly (double X, double Y)[] Shield =
        { (12, 3), (19, 6), (19, 11), (17.6, 15.2), (15.2, 18.4), (12, 21), (8.8, 18.4), (6.4, 15.2), (5, 11), (5, 6) };

    static bool Inside(double x, double y)
    {
        bool c = false;
        for (int i = 0, j = Shield.Length - 1; i < Shield.Length; j = i++)
            if ((Shield[i].Y > y) != (Shield[j].Y > y) &&
                x < (Shield[j].X - Shield[i].X) * (y - Shield[i].Y) / (Shield[j].Y - Shield[i].Y) + Shield[i].X) c = !c;
        return c;
    }

    static double SegDist(double px, double py, double ax, double ay, double bx, double by)
    {
        double dx = bx - ax, dy = by - ay, t = Math.Clamp(((px - ax) * dx + (py - ay) * dy) / (dx * dx + dy * dy), 0, 1);
        double qx = ax + t * dx - px, qy = ay + t * dy - py;
        return Math.Sqrt(qx * qx + qy * qy);
    }

    static byte[] Render(int size)
    {
        const int SS = 3;                       // supersampling per axis
        double unit = size / 30.0;              // shield box (24 units) fills 80% of the icon
        var raw = new byte[size * (size * 3 + 1)];
        int o = 0;
        for (int y = 0; y < size; y++)
        {
            raw[o++] = 0;                       // PNG filter: none
            for (int x = 0; x < size; x++)
            {
                double r = 0, g = 0, b = 0;
                for (int sy = 0; sy < SS; sy++)
                    for (int sx = 0; sx < SS; sx++)
                    {
                        double ux = ((x + (sx + .5) / SS) - size / 2.0) / unit + 12, uy = ((y + (sy + .5) / SS) - size / 2.0) / unit + 12;
                        // background #4F46E5, shield white, check mark in the background colour
                        double cr = 0x4F, cg = 0x46, cb = 0xE5;
                        if (Inside(ux, uy))
                        {
                            bool tick = SegDist(ux, uy, 9, 12, 11, 14) < 0.9 || SegDist(ux, uy, 11, 14, 15, 10) < 0.9;
                            if (!tick) { cr = cg = cb = 255; }
                        }
                        r += cr; g += cg; b += cb;
                    }
                int n = SS * SS;
                raw[o++] = (byte)(r / n); raw[o++] = (byte)(g / n); raw[o++] = (byte)(b / n);
            }
        }
        return Png(size, size, raw);
    }

    /// Minimal PNG writer: 8-bit RGB, no interlace, one IDAT chunk.
    static byte[] Png(int w, int h, byte[] raw)
    {
        using var ms = new MemoryStream();
        ms.Write(new byte[] { 0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A });
        var ihdr = new byte[13];
        BE(ihdr, 0, w); BE(ihdr, 4, h); ihdr[8] = 8; ihdr[9] = 2;
        Chunk(ms, "IHDR", ihdr);
        using (var z = new MemoryStream())
        {
            using (var zs = new ZLibStream(z, CompressionLevel.Optimal, true)) zs.Write(raw);
            Chunk(ms, "IDAT", z.ToArray());
        }
        Chunk(ms, "IEND", Array.Empty<byte>());
        return ms.ToArray();
    }

    static void BE(byte[] b, int o, int v) { b[o] = (byte)(v >> 24); b[o + 1] = (byte)(v >> 16); b[o + 2] = (byte)(v >> 8); b[o + 3] = (byte)v; }

    static void Chunk(Stream s, string type, byte[] data)
    {
        var len = new byte[4]; BE(len, 0, data.Length); s.Write(len);
        var t = Encoding.ASCII.GetBytes(type); s.Write(t); s.Write(data);
        uint crc = 0xFFFFFFFF;
        foreach (var b in t) crc = Table[(crc ^ b) & 0xFF] ^ (crc >> 8);
        foreach (var b in data) crc = Table[(crc ^ b) & 0xFF] ^ (crc >> 8);
        var c = new byte[4]; BE(c, 0, (int)~crc); s.Write(c);
    }

    static readonly uint[] Table = Enumerable.Range(0, 256).Select(n =>
    {
        uint c = (uint)n;
        for (int k = 0; k < 8; k++) c = (c & 1) != 0 ? 0xEDB88320 ^ (c >> 1) : c >> 1;
        return c;
    }).ToArray();
}
