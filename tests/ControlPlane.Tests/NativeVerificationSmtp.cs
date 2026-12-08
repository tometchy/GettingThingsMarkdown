using System.Net;
using System.Net.Security;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using System.Text.RegularExpressions;

namespace GettingThingsMarkdown.Tests;

// Disposable loopback SMTP peer: real TCP, STARTTLS, AUTH LOGIN and MIME DATA.
// The first DATA is accepted in memory, then the connection is closed without
// a final response. No production transport replacement or external mail.
internal sealed class NativeVerificationSmtp : IDisposable
{
    private readonly TcpListener listener = new(IPAddress.Loopback, 0);
    private readonly CancellationTokenSource deadline = new(TimeSpan.FromSeconds(45));
    private readonly X509Certificate2 certificate;
    private readonly RemoteCertificateValidationCallback? previousValidation;
    public int Port => ((IPEndPoint)listener.LocalEndpoint).Port;
    public Task Completion { get; }

    public NativeVerificationSmtp(bool loseBothAcks, Action<string> accept)
    {
        using var key = RSA.Create(2048);
        var request = new CertificateRequest("CN=127.0.0.1", key,
            HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        var san = new SubjectAlternativeNameBuilder();
        san.AddIpAddress(IPAddress.Loopback);
        request.CertificateExtensions.Add(san.Build());
        certificate = request.CreateSelfSigned(DateTimeOffset.UtcNow.AddMinutes(-5),
            DateTimeOffset.UtcNow.AddHours(1));
        var pin = certificate.GetRawCertData();
        listener.Start();
        // SmtpClient uses this callback for STARTTLS. Only this ephemeral
        // certificate may bypass chain trust, never hostname validation.
        // Restore the previous callback when this test ends.
        previousValidation = ServicePointManager.ServerCertificateValidationCallback;
        ServicePointManager.ServerCertificateValidationCallback = (sender, cert, chain, errors) =>
            cert is not null && cert.GetRawCertData().AsSpan().SequenceEqual(pin)
                ? (errors & ~SslPolicyErrors.RemoteCertificateChainErrors) == SslPolicyErrors.None
                : previousValidation?.Invoke(sender, cert, chain, errors) ?? errors == SslPolicyErrors.None;
        Completion = RunAsync(loseBothAcks, accept, deadline.Token);
    }

    private async Task RunAsync(bool loseBothAcks, Action<string> accept, CancellationToken ct)
    {
        for (int attempt = 0; attempt < 2; attempt++)
        {
            using var client = await listener.AcceptTcpClientAsync(ct);
            using var raw = client.GetStream();
            using (var plain = new Conversation(raw, ct))
            {
                await plain.Send("220 localhost fixture");
                await plain.Expect("EHLO ");
                await plain.Send("250-localhost", "250 STARTTLS");
                await plain.Expect("STARTTLS");
                await plain.Send("220 Ready to start TLS");
            }
            using var tls = new SslStream(raw, leaveInnerStreamOpen: true);
            await tls.AuthenticateAsServerAsync(new SslServerAuthenticationOptions
            {
                ServerCertificate = certificate
            }, ct);
            Assert.True(tls.IsEncrypted && tls.IsAuthenticated);
            using var smtp = new Conversation(tls, ct);
            await smtp.Expect("EHLO ");
            await smtp.Send("250-localhost", "250 AUTH LOGIN");
            var login = await smtp.Expect("AUTH LOGIN");
            var fields = login.Split(' ', StringSplitOptions.RemoveEmptyEntries);
            Assert.True(fields.Length is 2 or 3);
            string username;
            if (fields.Length == 2)
            {
                await smtp.Send("334 VXNlcm5hbWU6");
                username = await smtp.Read();
            }
            else username = fields[2];
            Assert.True(Encoding.UTF8.GetString(Convert.FromBase64String(username)) == "fixture");
            await smtp.Send("334 UGFzc3dvcmQ6");
            Assert.True(Encoding.UTF8.GetString(Convert.FromBase64String(await smtp.Read())) == "fixture");
            await smtp.Send("235 Authentication successful");
            await smtp.Expect("MAIL FROM:<fixture@example.test>");
            await smtp.Send("250 OK");
            await smtp.Expect("RCPT TO:<User@example.test>");
            await smtp.Send("250 OK");
            await smtp.Expect("DATA");
            await smtp.Send("354 End with dot");
            var data = new List<string>();
            while (true)
            {
                var line = await smtp.Read();
                if (line == ".") break;
                Assert.True(data.Count < 1024 && line.Length < 8192, "smtp_fixture_message_limit");
                data.Add(line.StartsWith("..", StringComparison.Ordinal) ? line[1..] : line);
            }
            accept(DecodeBody(data));
            if (attempt == 0 || loseBothAcks)
                continue; // DATA accepted; no 250, connection closed by disposal
            await smtp.Send("250 Message accepted");
            // SmtpClient may send QUIT when disposed, or simply close.
            var final = await smtp.ReadOptional();
            if (final is not null)
            {
                Assert.True(final.Equals("QUIT", StringComparison.OrdinalIgnoreCase), "smtp_fixture_expected_quit");
                await smtp.Send("221 Bye");
            }
        }
    }

    private static string DecodeBody(List<string> lines)
    {
        var separator = lines.IndexOf("");
        Assert.True(separator >= 0, "smtp_fixture_missing_mime_body");
        var headers = string.Join("\n", lines.Take(separator));
        var body = string.Join("\r\n", lines.Skip(separator + 1));
        var encoding = Regex.Match(headers, @"(?im)^Content-Transfer-Encoding:\s*(\S+)").Groups[1].Value;
        if (encoding.Equals("base64", StringComparison.OrdinalIgnoreCase))
            return Encoding.UTF8.GetString(Convert.FromBase64String(body));
        if (encoding.Equals("quoted-printable", StringComparison.OrdinalIgnoreCase))
            return Regex.Replace(body.Replace("=\r\n", ""), @"=([A-Fa-f0-9]{2})",
                m => ((char)Convert.ToByte(m.Groups[1].Value, 16)).ToString());
        return body;
    }

    private sealed class Conversation(Stream stream, CancellationToken ct) : IDisposable
    {
        private readonly StreamReader reader = new(stream, Encoding.ASCII, false, 1024, true);
        private readonly StreamWriter writer = new(stream, Encoding.ASCII, 1024, true)
            { NewLine = "\r\n", AutoFlush = true };

        public async Task<string?> ReadOptional() => await reader.ReadLineAsync(ct);
        public async Task<string> Read() => await ReadOptional() ??
            throw new IOException("smtp_fixture_unexpected_eof");

        public async Task<string> Expect(string prefix)
        {
            var line = await Read();
            Assert.True(line.StartsWith(prefix, StringComparison.OrdinalIgnoreCase),
                "smtp_fixture_unexpected_command");
            return line;
        }

        public async Task Send(params string[] lines)
        {
            foreach (var line in lines) await writer.WriteLineAsync(line.AsMemory(), ct);
        }

        public void Dispose()
        {
            writer.Dispose();
            reader.Dispose();
        }
    }

    public void Dispose()
    {
        ServicePointManager.ServerCertificateValidationCallback = previousValidation;
        deadline.Cancel();
        listener.Stop();
        try { Completion.GetAwaiter().GetResult(); }
        catch (Exception) { /* The test awaits Completion; cleanup must not mask its failure. */ }
        certificate.Dispose();
        deadline.Dispose();
    }
}
