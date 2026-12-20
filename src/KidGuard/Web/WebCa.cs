using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace KidGuard;

/// Private certificate authority for the phone web UI. The CA (ECDSA P-256, 5 years, pathlen 0) is made once
/// ('web ca'); the web server certificate is signed by it, so a phone that trusts the CA (iOS .mobileconfig)
/// accepts the HTTPS page without warning, which iOS requires for service workers and Web Push.
/// The CA private key stays in the ACL-locked ProgramData folder (ca.pfx) with a mirror in HKLM; only the
/// public certificate is ever served (/ca.cer, /ca.mobileconfig). Never exposed over the web API.
public static class WebCa
{
    const string Prefix = "KidGuard Local CA";   // must not contain the server cert name "KidGuard Web"
    const string RegName = "CaPfx";
    static readonly object G = new();
    static X509Certificate2? cached;              // CA incl. private key, loaded on demand
    static byte[]? publicDer;

    static string PfxFile => Path.Combine(Store.Data, "ca.pfx");

    /// Load the CA (file, else registry mirror) or create it. Returns a cert with private key.
    public static X509Certificate2 Ensure()
    {
        lock (G)
        {
            if (cached != null) return cached;
            byte[]? pfx = null;
            try { if (File.Exists(PfxFile)) pfx = File.ReadAllBytes(PfxFile); } catch { }
            if (pfx == null)
            {
                try { var r = Store.ReadReg(RegName); if (r != null) { pfx = Convert.FromBase64String(r); Store.Log("TAMPER: web CA file missing - restored from registry mirror"); } } catch { }
            }
            if (pfx != null)
            {
                try
                {
                    var c = new X509Certificate2(pfx, "", X509KeyStorageFlags.EphemeralKeySet | X509KeyStorageFlags.Exportable);
                    if (c.HasPrivateKey) { Persist(pfx); Set(c); return c; }
                }
                catch { Store.Log("ERROR: web CA unreadable, creating a new one"); }
            }
            return Create();
        }
    }

    static void Set(X509Certificate2 c) { cached = c; publicDer = c.Export(X509ContentType.Cert); }

    static void Persist(byte[] pfx)
    {
        try
        {
            Directory.CreateDirectory(Store.Data);
            if (!File.Exists(PfxFile) || !File.ReadAllBytes(PfxFile).AsSpan().SequenceEqual(pfx)) File.WriteAllBytes(PfxFile, pfx);
        }
        catch { }
        Store.WriteReg(RegName, Convert.ToBase64String(pfx));
    }

    static X509Certificate2 Create()
    {
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var name = $"CN={Prefix} {Convert.ToHexString(RandomNumberGenerator.GetBytes(2))}, O=KidGuard";
        var req = new CertificateRequest(name, key, HashAlgorithmName.SHA256);
        req.CertificateExtensions.Add(new X509BasicConstraintsExtension(true, true, 0, true));
        req.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.KeyCertSign | X509KeyUsageFlags.CrlSign, true));
        req.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(req.PublicKey, false));
        using var tmp = req.CreateSelfSigned(DateTimeOffset.Now.AddDays(-1), DateTimeOffset.Now.AddYears(5));
        var pfx = tmp.Export(X509ContentType.Pfx, "");
        Persist(pfx);
        var c = new X509Certificate2(pfx, "", X509KeyStorageFlags.EphemeralKeySet | X509KeyStorageFlags.Exportable);
        Set(c);
        Store.Log("Web CA created: " + Fingerprint());
        return c;
    }

    /// Drop the CA and make a new one. The phone must install and trust the new profile afterwards.
    public static void Rotate()
    {
        lock (G) { Wipe(); Create(); }
    }

    /// Uninstall: delete CA key material (file + registry mirror).
    public static void Remove()
    {
        lock (G) Wipe();
    }

    static void Wipe()
    {
        cached?.Dispose(); cached = null; publicDer = null;
        try { if (File.Exists(PfxFile)) File.Delete(PfxFile); } catch { }
        try { using var k = Microsoft.Win32.Registry.LocalMachine.OpenSubKey(Store.RegPath, true); k?.DeleteValue(RegName, false); } catch { }
    }

    /// Sign a server certificate (ECDSA P-256, 1 year, SAN dns + ip, serverAuth) and return it with its private key.
    public static X509Certificate2 IssueServer(string cn, IEnumerable<string> dns, IEnumerable<IPAddress> ips)
    {
        var ca = Ensure();
        using var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var req = new CertificateRequest("CN=" + cn, key, HashAlgorithmName.SHA256);
        var san = new SubjectAlternativeNameBuilder();
        foreach (var d in dns.Distinct(StringComparer.OrdinalIgnoreCase)) san.AddDnsName(d);
        foreach (var ip in ips.Distinct()) san.AddIpAddress(ip);
        req.CertificateExtensions.Add(san.Build());
        req.CertificateExtensions.Add(new X509BasicConstraintsExtension(false, false, 0, true));
        req.CertificateExtensions.Add(new X509KeyUsageExtension(X509KeyUsageFlags.DigitalSignature, true));
        req.CertificateExtensions.Add(new X509EnhancedKeyUsageExtension(new OidCollection { new Oid("1.3.6.1.5.5.7.3.1") }, true));
        req.CertificateExtensions.Add(new X509SubjectKeyIdentifierExtension(req.PublicKey, false));
        // iOS rejects server certificates valid for more than 398 days
        using var signed = req.Create(ca, DateTimeOffset.Now.AddDays(-1), DateTimeOffset.Now.AddDays(365), RandomNumberGenerator.GetBytes(16));
        using var withKey = signed.CopyWithPrivateKey(key);
        return new X509Certificate2(withKey.Export(X509ContentType.Pfx, ""), "",
            X509KeyStorageFlags.MachineKeySet | X509KeyStorageFlags.PersistKeySet | X509KeyStorageFlags.Exportable);
    }

    /// Subject of the current CA, used to recognise server certificates it issued.
    public static string Subject => Ensure().Subject;

    /// Public CA certificate (DER). No private key material.
    public static byte[] Der() { Ensure(); lock (G) return publicDer!; }

    public static string Fingerprint()
    {
        try { return string.Join(":", SHA256.HashData(Der()).Select(b => b.ToString("X2"))); } catch { return "-"; }
    }

    public static string Expires() { try { return Ensure().NotAfter.ToString("yyyy-MM-dd"); } catch { return "-"; } }

    /// iOS configuration profile that installs the CA as a root certificate. The parent still has to enable it under
    /// Settings > General > About > Certificate Trust Settings. Same CA => same profile UUIDs (re-install replaces).
    public static byte[] MobileConfig()
    {
        var der = Der();
        var h = SHA256.HashData(der);
        string Uuid(int off) => new Guid(h.AsSpan(off, 16)).ToString().ToUpperInvariant();
        var xml = $"""
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>PayloadContent</key>
  <array>
    <dict>
      <key>PayloadCertificateFileName</key><string>kidguard-ca.cer</string>
      <key>PayloadContent</key><data>{Convert.ToBase64String(der)}</data>
      <key>PayloadDescription</key><string>Lets this phone trust the KidGuard web page on your PC</string>
      <key>PayloadDisplayName</key><string>KidGuard Local CA</string>
      <key>PayloadIdentifier</key><string>local.kidguard.ca.cert</string>
      <key>PayloadType</key><string>com.apple.security.root</string>
      <key>PayloadUUID</key><string>{Uuid(0)}</string>
      <key>PayloadVersion</key><integer>1</integer>
    </dict>
  </array>
  <key>PayloadDescription</key><string>Trusts the KidGuard certificate authority of your PC</string>
  <key>PayloadDisplayName</key><string>KidGuard</string>
  <key>PayloadIdentifier</key><string>local.kidguard.ca</string>
  <key>PayloadOrganization</key><string>KidGuard</string>
  <key>PayloadRemovalDisallowed</key><false/>
  <key>PayloadType</key><string>Configuration</string>
  <key>PayloadUUID</key><string>{Uuid(16)}</string>
  <key>PayloadVersion</key><integer>1</integer>
</dict>
</plist>
""";
        return new UTF8Encoding(false).GetBytes(xml);
    }
}
