using System.ComponentModel.DataAnnotations;
using System.Text.Json.Serialization;

namespace Bifrost.Models;

public sealed record NamedNetwork(string Cidr, string Label, [property: JsonRequired] bool IsInternal);

public sealed class NetworkRangeInput
{
    [Required, StringLength(49)] public string Cidr { get; set; } = "";
    [Required, StringLength(80)] public string Label { get; set; } = "";
    [Required] public bool? IsInternal { get; set; }
}
