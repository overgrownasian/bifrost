using System.Text.Json;
using Bifrost.Models;
using Bifrost.Services;

internal static class EmailDeliveryChecks
{
    public static void Run(Action<bool, string> check)
    {
        SecurityEvent Event(object raw) => EventNormalizer.Normalize(JsonSerializer.SerializeToElement(raw), "endpoint_data", new());
        EmailDeliveryOutcome Read(object raw) => EmailMessages.Read(Event(raw)).Delivery;
        check(Read(new { DeliveryAction = "Blocked" }) == EmailDeliveryOutcome.Blocked &&
            Read(new { _source = new { message_raw = JsonSerializer.Serialize(new { DeliveryAction = "bLoCkEd", DeliveryLocation = "Quarantine" }) } }) ==
                (EmailDeliveryOutcome.Blocked | EmailDeliveryOutcome.Quarantined), "email delivery flags read explicit blocked outcomes from direct and embedded provider records");
        check(Read(new { DeliveryMessageInfo = new { DeliveryAction = "Blocked" } }) == EmailDeliveryOutcome.Blocked &&
            Read(new { deliveryAction = "blocked" }) == EmailDeliveryOutcome.Blocked,
            "submission delivery details and Defender camel-case delivery actions retain blocked outcomes");
        foreach (var action in new[] { "Delivered", "Junked", "deliveredToJunk" })
            check(EmailDelivery.Badge(Read(new { DeliveryAction = action, LatestDeliveryLocation = "Quarantine" })) is null,
                action + " followed by quarantine is not mislabeled as blocked delivery");
        check(EmailDelivery.Badge(Read(new { Verdict = "Phish", Subject = "Blocked", ActionType = "Blocked", LatestDeliveryLocation = "Quarantine" })) is null &&
            EmailDelivery.Badge(Read(new { DeliveryAction = "Replaced", DeliveryLocation = "Failed" })) is null,
            "threat verdicts, text, generic actions, later quarantine and delivery failures do not imply blocked delivery");
        check(EmailDelivery.Badge(Read(new { OriginalDeliveryLocation = "Inbox/Folder", LatestDeliveryLocation = "Quarantine" })) is null,
            "original inbox delivery remains distinct from subsequent quarantine");
        check(EmailDelivery.Badge(Read(new { DeliveryAction = "Blocked", LatestDeliveryLocation = "Inbox/Folder" }))?.Label == "Mixed delivery: includes blocked",
            "blocked delivery followed by recorded inbox delivery is explicitly mixed");
        check(Read(new { Operation = "TIUrlClickData", URLClickAction = "2", DeliveryAction = "Blocked" }) == EmailDeliveryOutcome.Unknown &&
            Read(new { ActionType = "ClickBlocked" }) == EmailDeliveryOutcome.Unknown &&
            Read(new { Operation = "MailItemsAccessed", DeliveryAction = "Blocked" }) == EmailDeliveryOutcome.Unknown,
            "blocked clicks and mail-access events cannot become blocked-delivery tags");
        var related = Event(new { Operation = "TIUrlClickData" }) with { RelatedEmail = JsonSerializer.SerializeToElement(new { DeliveryAction = "Blocked" }) };
        check(EmailMessages.Read(related).Delivery == EmailDeliveryOutcome.Blocked,
            "an explicit related email delivery action remains usable without conflating the click outcome");
        object Google(params string[] types) => new { event_type = "google_workspace", events = types.Select(type => new {
            name = "delivery", parameters = new[] { new { name = "event_info", messageValue = new {
                parameter = new[] { new { name = "mail_event_type", intValue = type } } } } } }).ToArray() };
        check(EmailDelivery.Badge(Read(Google("5")))?.Label == "Quarantined" &&
            EmailDelivery.Badge(Read(Google("5", "6")))?.Label == "Quarantine / release reported",
            "Google quarantine and release events remain distinguishable from blocked-at-delivery assertions");
        check(EmailDelivery.Badge(Read(Google("4"))) is null && Read(Google("30", "34")) == EmailDeliveryOutcome.Unknown,
            "Google post-delivery spam classification, bounces and rate limits do not falsely claim blocked delivery");
        check(EmailDelivery.Badge(Read(new { event_type = "google_workspace", message_info = new { post_delivery_info = new { action_type = 21 } } })) is null,
            "a Google recipient blocking a sender after delivery does not imply the email was blocked");
        var blocked = Event(new { Id = "blocked", NetworkMessageId = "same", RecipientEmailAddress = "a@example.com", DeliveryAction = "Blocked" });
        var delivered = Event(new { Id = "delivered", NetworkMessageId = "same", RecipientEmailAddress = "b@example.com", DeliveryAction = "Delivered" });
        var group = EmailMessages.Group([blocked, delivered]).Single();
        check(group.Recipients.Length == 2 && group.EventIds.Length == 2 && EmailDelivery.Badge(group.Delivery)?.Label == "Mixed delivery: includes blocked" &&
            EmailMessages.Group([delivered, blocked]).Single().Delivery == group.Delivery,
            "grouped email rows retain mixed recipient outcomes independent of evidence order");
        check(EmailDelivery.Badge(EmailMessages.Group([blocked, Event(new { Id = "unknown", NetworkMessageId = "same" })]).Single().Delivery)?.Label == "Blocked at delivery",
            "missing delivery fields do not erase an observed delivery block");
        check(PhishingEvidence.Read(Event(new { event_type = "office365_events", Operation = "TIMailData", Verdict = "Phish", DeliveryAction = "Blocked" }))?.Email.Delivery == EmailDeliveryOutcome.Blocked,
            "phishing records use the same blocked-delivery evidence as the email list");
    }
}
