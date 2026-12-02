using System.Security.Cryptography;

namespace VulnPlatform.Api;

public static class Totp
{
    public static bool Verify(string base32Secret, string code)
    {
        if (code.Length != 6 || !code.All(char.IsAsciiDigit))
            return false;

        var secret = DecodeBase32(base32Secret);
        var timestep = DateTimeOffset.UtcNow.ToUnixTimeSeconds() / 30;
        for (var delta = -1; delta <= 1; delta++)
        {
            if (Generate(secret, timestep + delta) == code)
                return true;
        }

        return false;
    }

    private static string Generate(byte[] secret, long timestep)
    {
        var counter = BitConverter.GetBytes(timestep);
        if (BitConverter.IsLittleEndian)
            Array.Reverse(counter);

        using var hmac = new HMACSHA1(secret);
        var hash = hmac.ComputeHash(counter);
        var offset = hash[^1] & 0xf;
        var binaryCode = ((hash[offset] & 0x7f) << 24)
            | ((hash[offset + 1] & 0xff) << 16)
            | ((hash[offset + 2] & 0xff) << 8)
            | (hash[offset + 3] & 0xff);
        return (binaryCode % 1_000_000).ToString("D6");
    }

    private static byte[] DecodeBase32(string value)
    {
        value = value.Trim().TrimEnd('=').Replace(" ", "").ToUpperInvariant();
        var buffer = new byte[value.Length * 5 / 8];
        var bits = 0;
        var bitCount = 0;
        var index = 0;

        foreach (var ch in value)
        {
            var val = ch is >= 'A' and <= 'Z'
                ? ch - 'A'
                : ch is >= '2' and <= '7'
                    ? ch - '2' + 26
                    : -1;
            if (val < 0)
                continue;

            bits = (bits << 5) | val;
            bitCount += 5;
            if (bitCount >= 8)
            {
                buffer[index++] = (byte)((bits >> (bitCount - 8)) & 0xff);
                bitCount -= 8;
            }
        }

        return buffer[..index];
    }
}
