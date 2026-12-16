"""The Java side of the verifier, kept as text and written out for each run.

``DRIVER`` is one source file the ``java`` launcher runs as it stands. It
compiles each project in memory with the JDK's own compiler, the original
sources first and the instrumented copy after, then runs the instrumented
``Main`` twice in fresh class loaders and writes one JSON line per project.
``TRACE`` is compiled into every instrumented project. Its methods stand in
for the eight ``getInstance`` calls, record each one and delegate to it.
"""

# Method of the recorder that stands in for each service's getInstance.
RECORDERS = {
    "MessageDigest": "messageDigest",
    "Mac": "mac",
    "Cipher": "cipher",
    "KeyGenerator": "keyGenerator",
    "KeyPairGenerator": "keyPairGenerator",
    "Signature": "signature",
    "KeyAgreement": "keyAgreement",
    "SecretKeyFactory": "secretKeyFactory",
}
PACKAGE = "cbomtrace"

_METHOD = """
    public static {service} {method}(String site, String algorithm) throws {throws} {{
        try {{
            {service} made = {service}.getInstance(algorithm);
            record("{service}", site, algorithm, true);
            return made;
        }} catch ({throws_or} | RuntimeException error) {{
            record("{service}", site, algorithm, false);
            throw error;
        }}
    }}
"""


def _methods():
    parts = []
    for service, method in RECORDERS.items():
        thrown = ["NoSuchAlgorithmException"]
        if service == "Cipher":
            thrown.append("NoSuchPaddingException")
        parts.append(
            _METHOD.format(
                service=service,
                method=method,
                throws=", ".join(thrown),
                throws_or=" | ".join(thrown),
            )
        )
    return "".join(parts)


TRACE = (
    """package cbomtrace;

import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.Signature;
import java.util.LinkedHashSet;
import java.util.Set;
import javax.crypto.Cipher;
import javax.crypto.KeyAgreement;
import javax.crypto.KeyGenerator;
import javax.crypto.Mac;
import javax.crypto.NoSuchPaddingException;
import javax.crypto.SecretKeyFactory;

public final class Trace {
    public static final Set<String> EVENTS = new LinkedHashSet<>();
    public static boolean overflow;

    private Trace() {
    }

    private static String quote(String text) {
        StringBuilder out = new StringBuilder("\\"");
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            if (c == '"' || c == '\\\\' || c < 0x20 || c > 0x7e) {
                out.append(String.format("\\\\u%04x", (int) c));
            } else {
                out.append(c);
            }
        }
        return out.append('"').toString();
    }

    private static synchronized void record(String service, String site, String algorithm, boolean made) {
        StringBuilder row = new StringBuilder("{\\"service\\":").append(quote(service));
        row.append(",\\"site\\":").append(quote(site));
        row.append(",\\"algorithm\\":").append(algorithm == null ? "null" : quote(algorithm));
        row.append(",\\"made\\":").append(made).append(",\\"stack\\":[");
        boolean first = true;
        for (StackTraceElement frame : new Throwable().getStackTrace()) {
            String name = frame.getClassName();
            if (name.startsWith("cbomtrace.")) {
                continue;
            }
            row.append(first ? "" : ",").append(quote(name + ":" + frame.getLineNumber()));
            first = false;
        }
        row.append("]}");
        if (EVENTS.size() < 2048) {
            EVENTS.add(row.toString());
        } else {
            overflow = true;
        }
    }
"""
    + _methods()
    + "}\n"
)

DRIVER = r"""
import java.io.BufferedWriter;
import java.io.ByteArrayOutputStream;
import java.io.OutputStream;
import java.io.PrintStream;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.stream.Collectors;
import java.util.stream.Stream;
import javax.tools.Diagnostic;
import javax.tools.DiagnosticCollector;
import javax.tools.FileObject;
import javax.tools.ForwardingJavaFileManager;
import javax.tools.JavaCompiler;
import javax.tools.JavaFileObject;
import javax.tools.SimpleJavaFileObject;
import javax.tools.StandardJavaFileManager;
import javax.tools.StandardLocation;
import javax.tools.ToolProvider;

public final class Driver {
    static final class Source extends SimpleJavaFileObject {
        final String text;

        Source(String name, String text) {
            super(URI.create("mem:///" + name), Kind.SOURCE);
            this.text = text;
        }

        @Override
        public CharSequence getCharContent(boolean ignoreEncodingErrors) {
            return text;
        }
    }

    static final class Output extends SimpleJavaFileObject {
        final ByteArrayOutputStream bytes = new ByteArrayOutputStream();

        Output(String name) {
            super(URI.create("mem:///" + name.replace('.', '/') + ".class"), Kind.CLASS);
        }

        @Override
        public OutputStream openOutputStream() {
            return bytes;
        }
    }

    static final class Memory extends ForwardingJavaFileManager<StandardJavaFileManager> {
        final Map<String, Output> classes = new LinkedHashMap<>();

        Memory(StandardJavaFileManager standard) {
            super(standard);
        }

        @Override
        public JavaFileObject getJavaFileForOutput(
                Location location, String name, JavaFileObject.Kind kind, FileObject sibling) {
            Output output = new Output(name);
            classes.put(name, output);
            return output;
        }

        @Override
        public void close() {
            // The standard manager is shared by every compilation of the run.
        }
    }

    static final class Loader extends ClassLoader {
        final Map<String, Output> classes;

        Loader(Map<String, Output> classes) {
            super(ClassLoader.getPlatformClassLoader());
            this.classes = classes;
        }

        @Override
        protected Class<?> findClass(String name) throws ClassNotFoundException {
            Output output = classes.get(name);
            if (output == null) {
                throw new ClassNotFoundException(name);
            }
            byte[] code = output.bytes.toByteArray();
            return defineClass(name, code, 0, code.length);
        }
    }

    static final class Failure extends Exception {
        final String status;

        Failure(String status, String detail) {
            super(detail);
            this.status = status;
        }
    }

    static JavaCompiler compiler;
    static StandardJavaFileManager standard;
    static ByteArrayOutputStream captured = new ByteArrayOutputStream();

    static String quote(String text) {
        StringBuilder out = new StringBuilder("\"");
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            if (c == '"' || c == '\\' || c < 0x20 || c > 0x7e) {
                out.append(String.format("\\u%04x", (int) c));
            } else {
                out.append(c);
            }
        }
        return out.append('"').toString();
    }

    static Map<String, Output> compile(Path root, Source extra, String status) throws Exception {
        List<JavaFileObject> units = new ArrayList<>();
        try (Stream<Path> walk = Files.walk(root)) {
            for (Path file : walk.filter(Files::isRegularFile).sorted().collect(Collectors.toList())) {
                String name = root.relativize(file).toString().replace('\\', '/');
                units.add(new Source(name, Files.readString(file, StandardCharsets.UTF_8)));
            }
        }
        if (extra != null) {
            units.add(extra);
        }
        DiagnosticCollector<JavaFileObject> diagnostics = new DiagnosticCollector<>();
        Memory memory = new Memory(standard);
        List<String> options = Arrays.asList("-proc:none", "-Xlint:none", "-nowarn");
        boolean done = compiler.getTask(null, memory, diagnostics, options, null, units).call();
        if (!done) {
            StringBuilder detail = new StringBuilder();
            for (Diagnostic<? extends JavaFileObject> problem : diagnostics.getDiagnostics()) {
                if (problem.getKind() == Diagnostic.Kind.ERROR && detail.length() < 400) {
                    String where = problem.getSource() == null ? "" : problem.getSource().getName();
                    detail.append(where).append(':').append(problem.getLineNumber()).append(' ');
                    detail.append(problem.getMessage(Locale.ROOT)).append("; ");
                }
            }
            throw new Failure(status, detail.toString());
        }
        return memory.classes;
    }

    /** Run Main once in a fresh loader. Return its events and what it printed. */
    static String[] once(Map<String, Output> classes, String project, long timeout) throws Exception {
        Loader loader = new Loader(classes);
        Method main = loader.loadClass(project + ".Main").getMethod("main", String[].class);
        // Only a normal return clears failure. A fixture can override an exception's
        // toString() and return null or even throw while we are handling the error.
        String[] failure = {"main did not return"};
        captured.reset();
        Thread thread = new Thread(() -> {
            try {
                main.invoke(null, (Object) new String[0]);
                failure[0] = null;
            } catch (InvocationTargetException error) {
                failure[0] = error.getCause().getClass().getName();
            } catch (Throwable error) {
                failure[0] = error.getClass().getName();
            }
        });
        thread.setDaemon(true);
        thread.start();
        thread.join(timeout);
        if (thread.isAlive()) {
            throw new Failure("timeout", "main did not return");
        }
        if (failure[0] != null) {
            throw new Failure("exception", failure[0]);
        }
        Class<?> trace = loader.loadClass("cbomtrace.Trace");
        if (trace.getField("overflow").getBoolean(null)) {
            throw new Failure("overflow", "too many distinct calls");
        }
        Collection<?> events = (Collection<?>) trace.getField("EVENTS").get(null);
        String rows = events.stream().map(String::valueOf).collect(Collectors.joining(","));
        return new String[] {rows, captured.toString(StandardCharsets.UTF_8)};
    }

    static String run(Path work, String project, Source trace, long timeout) {
        String status = "ok";
        String detail = "";
        String events = "";
        try {
            compile(work.resolve("original").resolve(project), null, "compile");
            Map<String, Output> classes =
                    compile(work.resolve("traced").resolve(project), trace, "instrument");
            String[] first = once(classes, project, timeout);
            String[] second = once(classes, project, timeout);
            if (!Arrays.equals(first, second)) {
                throw new Failure("unstable", "two runs differ");
            }
            events = first[0];
        } catch (Failure failure) {
            status = failure.status;
            detail = String.valueOf(failure.getMessage());
        } catch (Throwable error) {
            status = "error";
            detail = String.valueOf(error);
        }
        return "{\"project\":" + quote(project) + ",\"status\":" + quote(status)
                + ",\"detail\":" + quote(detail) + ",\"events\":[" + events + "]}";
    }

    public static void main(String[] args) throws Exception {
        if (Runtime.version().feature() < 17) {
            System.err.println("a JDK of release 17 or later is required");
            System.exit(4);
        }
        Path work = Path.of(args[0]);
        List<String> projects = Files.readAllLines(Path.of(args[1]), StandardCharsets.UTF_8);
        long timeout = Long.parseLong(args[3]);
        Locale.setDefault(Locale.ROOT);
        compiler = ToolProvider.getSystemJavaCompiler();
        if (compiler == null) {
            System.err.println("this Java runtime has no compiler");
            System.exit(4);
        }
        standard = compiler.getStandardFileManager(null, Locale.ROOT, StandardCharsets.UTF_8);
        standard.setLocation(StandardLocation.CLASS_PATH, List.of());
        standard.setLocation(StandardLocation.SOURCE_PATH, List.of());
        Source trace = new Source(
                "cbomtrace/Trace.java",
                Files.readString(work.resolve("Trace.java"), StandardCharsets.UTF_8));
        PrintStream sink = new PrintStream(captured, true, StandardCharsets.UTF_8);
        System.setOut(sink);
        System.setErr(sink);
        boolean stuck = false;
        try (BufferedWriter out = Files.newBufferedWriter(Path.of(args[2]), StandardCharsets.UTF_8)) {
            for (String project : projects) {
                String line = run(work, project, trace, timeout);
                out.write(line);
                out.newLine();
                out.flush();
                if (line.contains("\"status\":\"timeout\"")) {
                    stuck = true;
                    break;
                }
            }
        }
        // A project thread that never returns must not keep the process alive.
        Runtime.getRuntime().halt(stuck ? 5 : 0);
    }
}
"""
