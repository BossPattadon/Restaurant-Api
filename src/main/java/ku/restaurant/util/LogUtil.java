package ku.restaurant.util;

public final class LogUtil {

    private LogUtil() {
    }

    // Removes line breaks from text that comes from users, so nobody can
    // add fake lines to the log file (log injection)
    public static String clean(String text) {
        return text == null ? null : text.replaceAll("\\R", " ");
    }
}
