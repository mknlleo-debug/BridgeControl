import com.bridgecontrol.app.VoiceLogic;

/** Plain-main assertions for pure voice-command rules. */
public final class VoiceLogicTest {
    private static void check(boolean c, String name) {
        if (!c) throw new AssertionError(name);
    }

    public static void main(String[] args) {
        check(VoiceLogic.isStopCommand("stop"), "stop en");
        check(VoiceLogic.isStopCommand("Stop!"), "stop punct");
        check(VoiceLogic.isStopCommand("إيقاف"), "stop ar");
        check(VoiceLogic.isStopCommand("وقف"), "stop ar2");
        check(VoiceLogic.isStopCommand("ستوب"), "stop transliteration");
        check(!VoiceLogic.isStopCommand("افتح المفكرة واكتب اجتماع"), "task not stop");
        check(!VoiceLogic.isStopCommand("open the stopwatch app"), "stopwatch not stop");
        check(!VoiceLogic.isStopCommand("وقف الفيديو على يوتيوب"), "full task not stop ar");
        check(!VoiceLogic.isStopCommand("stop the music"), "full task not stop en");

        check(VoiceLogic.isNextCommand("next"), "next en");
        check(VoiceLogic.isNextCommand("التالي"), "next ar");
        check(VoiceLogic.isNextCommand("كمل"), "next ar2");
        check(!VoiceLogic.isNextCommand("افتح الملف التالي في المجلد"), "task not next");
        check(!VoiceLogic.isNextCommand("كمل الكتابة"), "full task not next ar");
        check(!VoiceLogic.isNextCommand("next slide"), "full task not next en");

        check("ar".equals(VoiceLogic.detectLang("افتح المفكرة")), "detect ar");
        check("en".equals(VoiceLogic.detectLang("open notepad")), "detect en");
        check("ar-EG".equals(VoiceLogic.recognizerLocale("ar")), "locale ar");
        check("en-US".equals(VoiceLogic.recognizerLocale("en")), "locale en");
        check("".equals(VoiceLogic.recognizerLocale("auto")), "locale auto");
        check("en".equals(VoiceLogic.nextLangSetting("ar")), "cycle ar->en");
        check("auto".equals(VoiceLogic.nextLangSetting("en")), "cycle en->auto");
        check("ar".equals(VoiceLogic.nextLangSetting("auto")), "cycle auto->ar");
        System.out.println("VoiceLogicTest OK");
    }
}
