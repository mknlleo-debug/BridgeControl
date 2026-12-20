import com.bridgecontrol.app.TelegramLogic;

/** Plain-main assertions for the pure Android Telegram rules. */
public final class TelegramLogicTest {
    private static void check(boolean condition, String name) {
        if (!condition) throw new AssertionError(name);
    }

    public static void main(String[] args) {
        check(TelegramLogic.parseChatId(" 123456 ") == 123456, "chat id");
        check(TelegramLogic.parseChatId("-100123") == -100123, "group id");
        check(!TelegramLogic.validChatId("0"), "zero rejected");
        check(!TelegramLogic.validChatId("12x"), "non-numeric rejected");
        check(!TelegramLogic.validChatId(""), "empty rejected");

        check(TelegramLogic.authorized(42, 42, 42, true), "authorized");
        check(!TelegramLogic.authorized(42, 42, 0, false),
                "private chat without sender rejected");
        check(TelegramLogic.parseChatId("١٢٣٤٥") == 12345,
                "arabic-indic chat id");
        check(TelegramLogic.route("وقف الفيديو")
                == TelegramLogic.Route.PLAIN, "arabic task not stop");
        check(!TelegramLogic.authorized(42, 43, 43, true),
                "wrong chat silently rejected");
        check(!TelegramLogic.authorized(42, 42, 43, true),
                "wrong sender silently rejected");
        check(!TelegramLogic.authorized(0, 0, 0, false),
                "zero allowed id rejected");
        check(TelegramLogic.authorized(-1001, -1001, 42, true),
                "explicit group with sender");
        check(!TelegramLogic.authorized(-1001, -1001, 0, false),
                "channel post without sender rejected");

        check(TelegramLogic.route("/status") == TelegramLogic.Route.STATUS,
                "status en");
        check(TelegramLogic.route("حالة") == TelegramLogic.Route.STATUS,
                "status ar");
        check(TelegramLogic.route("/screen@my_bot")
                == TelegramLogic.Route.SCREEN, "screen bot suffix");
        check(TelegramLogic.route("شاشة") == TelegramLogic.Route.SCREEN,
                "screen ar");
        check(TelegramLogic.route("/stop") == TelegramLogic.Route.STOP,
                "stop en");
        check(TelegramLogic.route("إيقاف") == TelegramLogic.Route.STOP,
                "stop ar");
        check(TelegramLogic.route("/help") == TelegramLogic.Route.HELP,
                "help en");
        check(TelegramLogic.route("مساعدة") == TelegramLogic.Route.HELP,
                "help ar");
        check(TelegramLogic.route("افتح المفكرة")
                == TelegramLogic.Route.PLAIN, "plain");
        check(TelegramLogic.route("  ") == TelegramLogic.Route.IGNORE,
                "empty ignored");

        check(TelegramLogic.shouldProcess(100, 100), "offset current");
        check(!TelegramLogic.shouldProcess(101, 100), "offset dedupe");
        check(TelegramLogic.nextOffset(100, 100) == 101, "next offset");
        check(TelegramLogic.nextOffset(200, 100) == 200,
                "offset never moves backwards");

        check(TelegramLogic.backoffMs(1, 0) == 2000, "backoff 2");
        check(TelegramLogic.backoffMs(2, 0) == 5000, "backoff 5");
        check(TelegramLogic.backoffMs(3, 0) == 10000, "backoff 10");
        check(TelegramLogic.backoffMs(4, 0) == 30000, "backoff 30");
        check(TelegramLogic.backoffMs(99, 0) == 30000, "backoff cap");
        check(TelegramLogic.backoffMs(4, 1) == 36000, "backoff jitter");

        TelegramLogic.RateLimiter rate = new TelegramLogic.RateLimiter();
        check(rate.accept("/status", 10000), "rate first");
        check(!rate.accept("/help", 10500), "rate one per second");
        check(rate.accept("/help", 11000), "rate after second");
        check(!rate.accept("/help", 12500), "duplicate burst");
        check(rate.accept("/help", 14100), "duplicate after window");

        String token = "123456789:AAEabcdefghijklmnopqrstuvwxyz012345";
        String dirty = "failed https://api.telegram.org/bot" + token
                + "/getUpdates token=" + token;
        String clean = TelegramLogic.redact(dirty, token);
        check(!clean.contains(token), "token redacted");
        check(clean.contains("api.telegram.org/bot•••"),
                "token URL redacted");
        String err = TelegramLogic.safeError(401, dirty, token);
        check(err.equals("Telegram HTTP 401 invalid token"),
                "401 sanitized");
        check(!TelegramLogic.safeError(500, dirty, token).contains(token),
                "500 sanitized");
        check(TelegramLogic.helpText().contains("/status")
                && TelegramLogic.helpText().contains("/screen")
                && TelegramLogic.helpText().contains("/stop"),
                "help commands");
        System.out.println("TelegramLogicTest OK");
    }
}
