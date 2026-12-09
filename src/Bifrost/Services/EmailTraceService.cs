using System.Globalization;
using System.Text.Json;
using Bifrost.Models;
using static Bifrost.Services.ResourceHttp;
using static Bifrost.Services.RemediationHttp;

namespace Bifrost.Services;

public sealed class EmailTraceService(ResourceHttp http, GraphConnection graph, IConfiguration config, TimeProvider clock)
{
    public const string Endpoint = "https://graph.microsoft.com/v1.0/admin/exchange/tracing/messageTraces";
    public bool Enabled => graph.IsConfigured && config.GetValue<bool>("MicrosoftGraph:MessageTraceEnabled");
    private void Verify(EmailMessage message)
    {
        if (!Enabled) throw new RemediationException("Enable Exchange Online message trace in Settings → Data connections. It uses the Graph connection with ExchangeMessageTrace.Read.All application permission and Microsoft's message-trace service principal provisioning.");
        if (message.InternetIds.Length != 1 || !MailResponder.ValidMessageId(message.InternetIds[0]))
            throw new RemediationException("Message tracing needs one Internet Message-ID for the selected email.");
    }
    public static bool TrustedPage(string value) => Uri.TryCreate(value,UriKind.Absolute,out var uri) && uri.Scheme=="https" && uri.Host=="graph.microsoft.com" &&
        uri.IsDefaultPort && uri.UserInfo.Length==0 && uri.Fragment.Length==0 && uri.AbsolutePath==new Uri(Endpoint).AbsolutePath;
    public async Task<EmailTraceResult> LoadAsync(EmailMessage message, DateTimeOffset start, DateTimeOffset end, CancellationToken ct)
    {
        Verify(message);
        var now=clock.GetUtcNow();
        if(start<now.AddDays(-90)||end>now||end<=start||end-start>TimeSpan.FromDays(10))
            throw new RemediationException("Exchange trace requires a window of at most ten days within the last 90 days, ending no later than now.");
        var rows=new List<EmailTraceRow>();var warnings=new List<string>();var seen=new HashSet<string>(StringComparer.Ordinal);
        var token=await http.MicrosoftToken(ct);
        string Time(DateTimeOffset value)=>value.UtcDateTime.ToString("yyyy-MM-ddTHH:mm:ssZ",CultureInfo.InvariantCulture);
        var url=Endpoint+"?$top=1000&$filter="+Esc($"messageId eq '{message.InternetIds[0].Replace("'","''")}' and receivedDateTime ge {Time(start)} and receivedDateTime le {Time(end)}");
        try {
            for(var page=0;url is not null;page++) {
                if(page>=5){warnings.Add("Trace reached the 5,000-row limit. Narrow the time window; results are partial.");break;}
                if(!TrustedPage(url)||!seen.Add(url))throw new RemediationException("Exchange returned an invalid or repeated trace continuation.");
                var response=await http.Get(url,token,ct);
                var values=Items(response,"value");
                if(values.Length>1000)throw new RemediationException("Exchange returned more trace rows than requested.");
                foreach(var row in values) {
                    if(Text(row,"messageId")!=message.InternetIds[0] || !Guid.TryParse(Text(row,"id"),out var id) ||
                        !RemediationRules.Email(Text(row,"recipientAddress")??"") || !DateTimeOffset.TryParse(Text(row,"receivedDateTime"),CultureInfo.InvariantCulture,DateTimeStyles.AssumeUniversal,out var received) || received<start.AddSeconds(-1)||received>end) {
                        warnings.Add("Unrelated or invalid trace rows were omitted.");continue;
                    }
                    var size=EventNormalizer.Field(row,"size");
                    rows.Add(new(id.ToString("D"),Text(row,"recipientAddress")!,Text(row,"senderAddress")??"Not reported",Text(row,"status")??"Unknown",received,Text(row,"fromIP"),Text(row,"toIP"),size.ValueKind==JsonValueKind.Number&&size.TryGetInt64(out var bytes)?bytes:null));
                }
                url=Text(response,"@odata.nextLink");
            }
        }
        catch(Exception error) when(InvestigationResponseService.Expected(error) && rows.Count>0) { warnings.Add("Trace could not finish. Returned recipients are partial; refresh to retry."); }
        return new(rows.DistinctBy(row=>(row.Id,row.Recipient.ToLowerInvariant())).OrderBy(row=>row.Received).ThenBy(row=>row.Recipient).ToArray(),warnings.Distinct().ToArray(),now);
    }
    public async Task<EmailTraceStep[]> DetailsAsync(EmailMessage message, EmailTraceRow row, CancellationToken ct)
    {
        Verify(message);
        if(!Guid.TryParse(row.Id,out var id)||!RemediationRules.Email(row.Recipient))throw new RemediationException("Invalid trace recipient.");
        var token=await http.MicrosoftToken(ct);
        var result=await http.Get(Endpoint+"/"+id.ToString("D")+"/getDetailsByRecipient(recipientAddress='"+Esc(row.Recipient.Replace("'","''"))+"')",token,ct);
        var values=Items(result,"value");
        if(values.Length>1000 || Text(result,"@odata.nextLink") is not null)throw new RemediationException("Exchange returned more detail steps than can be displayed. Narrow the trace window.");
        if(values.Any(step=>Text(step,"messageId")!=message.InternetIds[0]))throw new RemediationException("Exchange returned details for a different message.");
        return values.Select(step=>new EmailTraceStep(DateTimeOffset.TryParse(Text(step,"dateTime"),CultureInfo.InvariantCulture,DateTimeStyles.AssumeUniversal,out var time)?time:null,
            Text(step,"event")??"Not reported",Text(step,"action"),Text(step,"description"),Text(step,"data"))).OrderBy(step=>step.Timestamp).ToArray();
    }
}
