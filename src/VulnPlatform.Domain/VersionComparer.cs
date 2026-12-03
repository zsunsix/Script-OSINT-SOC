namespace VulnPlatform.Domain;

/// <summary>
/// Compara versões no estilo usado pelos ranges do NVD: segmentos separados por ".", "-", "_" ou "+";
/// segmentos numéricos comparam numericamente, os demais de forma ordinal (sem diferenciar caixa).
/// Um segmento ausente equivale a 0 ("2.4" == "2.4.0"); sufixos textuais (beta, rc) ficam antes
/// do release correspondente ("2.0-beta9" &lt; "2.0").
/// </summary>
public sealed class VersionComparer : IComparer<string>
{
    public static readonly VersionComparer Instance = new();

    private static readonly char[] Separators = ['.', '-', '_', '+', ':'];

    public int Compare(string? x, string? y)
    {
        if (ReferenceEquals(x, y)) return 0;
        if (x is null) return -1;
        if (y is null) return 1;

        var left = Tokenize(x);
        var right = Tokenize(y);
        var length = Math.Max(left.Count, right.Count);
        for (var i = 0; i < length; i++)
        {
            var a = i < left.Count ? left[i] : null;
            var b = i < right.Count ? right[i] : null;
            var result = CompareToken(a, b);
            if (result != 0)
                return result;
        }

        return 0;
    }

    private static int CompareToken(string? a, string? b)
    {
        var aNumeric = a is null || IsNumeric(a);
        var bNumeric = b is null || IsNumeric(b);
        if (aNumeric && bNumeric)
            return CompareNumeric(a ?? "0", b ?? "0");

        // Texto vs. ausente/número: pré-release (texto) é menor que release/número.
        if (!aNumeric && bNumeric) return -1;
        if (aNumeric && !bNumeric) return 1;
        return string.Compare(a, b, StringComparison.OrdinalIgnoreCase);
    }

    private static int CompareNumeric(string a, string b)
    {
        a = a.TrimStart('0');
        b = b.TrimStart('0');
        return a.Length != b.Length ? a.Length.CompareTo(b.Length) : string.CompareOrdinal(a, b);
    }

    private static bool IsNumeric(string value) => value.Length > 0 && value.All(char.IsAsciiDigit);

    /// <summary>Quebra também transições dígito/letra: "2.0beta9" -> 2, 0, beta, 9.</summary>
    private static List<string> Tokenize(string version)
    {
        var tokens = new List<string>();
        foreach (var part in version.Trim().Split(Separators, StringSplitOptions.RemoveEmptyEntries))
        {
            var start = 0;
            for (var i = 1; i <= part.Length; i++)
            {
                if (i == part.Length || char.IsAsciiDigit(part[i]) != char.IsAsciiDigit(part[i - 1]))
                {
                    tokens.Add(part[start..i]);
                    start = i;
                }
            }
        }

        return tokens;
    }
}
