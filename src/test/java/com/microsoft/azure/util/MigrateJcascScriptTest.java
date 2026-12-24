package com.microsoft.azure.util;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.Test;

/**
 * Runs the tests of {@code docs/migrate-jcasc.py}, {@code docs/test_migrate_jcasc.py}, where Python 3 is installed.
 */
class MigrateJcascScriptTest {

    private static final long TIMEOUT_SECONDS = 120;

    @Test
    void scriptTestsPass() throws Exception {
        assumeTrue(hasPython(), "python3 is not installed");
        Process process = new ProcessBuilder(
                        "python3", "-B", "-m", "unittest", "discover", "-s", "docs", "-p", "test_*.py")
                .directory(new File(System.getProperty("basedir", ".")))
                .redirectErrorStream(true)
                .start();
        String output = new String(process.getInputStream().readAllBytes(), StandardCharsets.UTF_8);
        assertTrue(process.waitFor(TIMEOUT_SECONDS, TimeUnit.SECONDS), output);
        assertEquals(0, process.exitValue(), output);
    }

    private static boolean hasPython() throws InterruptedException {
        try {
            Process process = new ProcessBuilder("python3", "--version")
                    .redirectErrorStream(true)
                    .start();
            process.getInputStream().readAllBytes();
            return process.waitFor(TIMEOUT_SECONDS, TimeUnit.SECONDS) && process.exitValue() == 0;
        } catch (IOException e) {
            return false;
        }
    }
}
