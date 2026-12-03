using System.Text;

namespace VulnPlatform.Domain;

/// <summary>Normalização e parsing de nomes CPE 2.3 (formatted string).</summary>
public static class Cpe
{
    /// <summary>Normaliza vendor/produto como no dicionário CPE do NVD: minúsculas, espaços viram "_".</summary>
    public static string Normalize(string value)
    {
        var builder = new StringBuilder(value.Length);
        var lastUnderscore = false;
        foreach (var ch in value.Trim().ToLowerInvariant())
        {
            var mapped = char.IsWhiteSpace(ch) ? '_' : ch;
            if (mapped == '_' && lastUnderscore)
                continue;
            lastUnderscore = mapped == '_';
            builder.Append(mapped);
        }

        return builder.ToString().Trim('_');
    }

    /// <summary>Divide "cpe:2.3:part:vendor:product:version:update:..." respeitando escapes ("\:").</summary>
    public static bool TryParse(string criteria, out CpeName name)
    {
        name = default;
        var fields = new List<string>(13);
        var current = new StringBuilder();
        for (var i = 0; i < criteria.Length; i++)
        {
            var ch = criteria[i];
            if (ch == '\\' && i + 1 < criteria.Length)
            {
                current.Append(criteria[++i]);
                continue;
            }

            if (ch == ':')
            {
                fields.Add(current.ToString());
                current.Clear();
                continue;
            }

            current.Append(ch);
        }

        fields.Add(current.ToString());
        if (fields.Count < 7 || fields[0] != "cpe" || fields[1] != "2.3" || fields[2].Length != 1)
            return false;

        name = new CpeName(fields[2][0], fields[3], fields[4], fields[5], fields[6]);
        return true;
    }
}

public readonly record struct CpeName(char Part, string Vendor, string Product, string Version, string Update);
