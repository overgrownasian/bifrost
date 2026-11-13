namespace Bifrost.Models;

public sealed record TimeRangeFields(string Prefix, DateTimeOffset? Start, DateTimeOffset? End, int? HistoryDays = null);
