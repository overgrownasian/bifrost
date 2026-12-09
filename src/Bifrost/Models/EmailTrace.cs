namespace Bifrost.Models;

public sealed record EmailTraceRow(string Id, string Recipient, string Sender, string Status, DateTimeOffset Received, string? FromIp, string? ToIp, long? Size);
public sealed record EmailTraceStep(DateTimeOffset? Timestamp, string Event, string? Action, string? Description, string? Data);
public sealed record EmailTraceResult(EmailTraceRow[] Rows, string[] Warnings, DateTimeOffset LoadedAt);
public sealed record EmailFlowEvent(DateTimeOffset? Timestamp, string Source, string Action, string[] Recipients, string? Location, string? Detail);
