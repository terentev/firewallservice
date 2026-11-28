package com.terentev.firewallservice;

import java.io.File;
import java.io.IOException;
import java.net.InetAddress;
import java.net.UnknownHostException;
import java.nio.channels.FileChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.Set;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.FutureTask;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;
import java.util.regex.Pattern;

public final class AllowFrom {
    static final Pattern NAME = Pattern.compile("[A-Za-z0-9_.-]{1,64}");
    private static final Pattern ADDRESS = Pattern.compile("[0-9A-Fa-f:.]{1,45}");
    private static final Pattern IPV4 = Pattern.compile("(?:0|[1-9][0-9]{0,2})(?:\\.(?:0|[1-9][0-9]{0,2})){3}");
    private static final int MAX_INPUT_BYTES = 45 + 64 + 2;
    private static final long UFW_CLEANUP_TIMEOUT_NANOS = TimeUnit.SECONDS.toNanos(5);
    private static final long UFW_ADD_TIMEOUT_NANOS = TimeUnit.SECONDS.toNanos(15);

    public static void main(String[] args) {
        if (args.length != 0) {
            System.exit(2);
            return;
        }

        var input = new FutureTask<>(() -> System.in.readNBytes(MAX_INPUT_BYTES + 1));
        Thread.startVirtualThread(input);
        try {
            byte[] request = input.get(5, TimeUnit.SECONDS);
            System.exit(apply(request, Path.of("/run/firewallservice-ufw.lock"), Path.of("/usr/sbin/ufw")));
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            System.exit(1);
        } catch (IOException | ExecutionException | TimeoutException e) {
            System.err.println("Firewall helper failed: " + e);
            System.exit(1);
        }
    }

    static int apply(byte[] input, Path lockPath, Path ufw) throws IOException, InterruptedException {
        if (input.length > MAX_INPUT_BYTES) {
            return 2;
        }
        String[] lines = new String(input, StandardCharsets.US_ASCII).split("\n", -1);
        if (lines.length != 3 || !lines[2].isEmpty() || !isNumericAddress(lines[0])
                || !NAME.matcher(lines[1]).matches()) {
            return 2;
        }

        var privatePermissions = PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------"));
        var lockOptions = Set.of(StandardOpenOption.CREATE, StandardOpenOption.WRITE, LinkOption.NOFOLLOW_LINKS);
        try (var channel = FileChannel.open(lockPath, lockOptions, privatePermissions);
             var lock = channel.tryLock()) {
            if (lock == null) {
                return 75;
            }

            String ip = lines[0];
            String name = lines[1];
            String prefix = "firewallservice " + nameHashPrefix(name) + " " + name;
            try {
                deletePreviousRules(ufw, ip, prefix);
            } catch (IOException e) {
                System.err.println("UFW rule cleanup failed: " + e.getMessage());
            }
            String comment = prefix + " " + Instant.now().truncatedTo(ChronoUnit.SECONDS);
            long addDeadline = System.nanoTime() + UFW_ADD_TIMEOUT_NANOS;
            return runUfw(ufw, addDeadline, ProcessBuilder.Redirect.DISCARD,
                    "allow", "from", ip, "comment", comment) ? 0 : 1;
        }
    }

    private static void deletePreviousRules(Path ufw, String ip, String prefix)
            throws IOException, InterruptedException {
        long deadline = System.nanoTime() + UFW_CLEANUP_TIMEOUT_NANOS;
        Pattern managedRule = Pattern.compile("ufw allow from (" + ADDRESS.pattern() + ") comment '("
                + Pattern.quote(prefix) + "(?: [^']*)?)'");
        InetAddress currentAddress = InetAddress.ofLiteral(ip);
        boolean ipv6 = ip.indexOf(':') >= 0;
        Path rules = Files.createTempFile("firewallservice-", ".rules");
        try {
            if (!runUfw(ufw, deadline, ProcessBuilder.Redirect.to(rules.toFile()), "show", "added")) {
                throw new IOException("ufw show added failed");
            }
            try (var reader = Files.newBufferedReader(rules)) {
                String line;
                while ((line = reader.readLine()) != null) {
                    var match = managedRule.matcher(line);
                    if (!match.matches() || !isNumericAddress(match.group(1))) {
                        continue;
                    }
                    String previousIp = match.group(1);
                    if (ipv6 == (previousIp.indexOf(':') >= 0)
                            && currentAddress.equals(InetAddress.ofLiteral(previousIp))) {
                        continue;
                    }
                    if (!runUfw(ufw, deadline, ProcessBuilder.Redirect.DISCARD,
                            "--force", "delete", "allow", "from", previousIp, "comment", match.group(2))) {
                        System.err.println("Could not delete old UFW rule from " + previousIp);
                    }
                }
            }
        } finally {
            Files.deleteIfExists(rules);
        }
    }

    private static boolean runUfw(Path ufw, long deadline, ProcessBuilder.Redirect output, String... arguments)
            throws IOException, InterruptedException {
        if (deadline - System.nanoTime() <= 0) {
            throw new IOException("Timed out updating ufw rules");
        }
        var command = new ArrayList<String>();
        command.add(ufw.toString());
        command.addAll(List.of(arguments));
        var builder = new ProcessBuilder(command)
                .redirectInput(new File("/dev/null"))
                .redirectOutput(output)
                .redirectError(ProcessBuilder.Redirect.INHERIT);
        builder.environment().put("LC_ALL", "C.UTF-8");
        Process process = builder.start();
        try {
            if (!process.waitFor(Math.max(0, deadline - System.nanoTime()), TimeUnit.NANOSECONDS)) {
                process.destroyForcibly().waitFor(1, TimeUnit.SECONDS);
                throw new IOException("Timed out updating ufw rules");
            }
            return process.exitValue() == 0;
        } finally {
            if (process.isAlive()) {
                process.destroyForcibly();
            }
        }
    }

    private static String nameHashPrefix(String name) throws IOException {
        try {
            byte[] digest = MessageDigest.getInstance("MD5").digest(name.getBytes(StandardCharsets.UTF_8));
            return HexFormat.of().formatHex(digest, 0, 5);
        } catch (NoSuchAlgorithmException e) {
            throw new IOException("MD5 is unavailable", e);
        }
    }

    static boolean isNumericAddress(String address) {
        if (!ADDRESS.matcher(address).matches()) {
            return false;
        }
        int lastColon = address.lastIndexOf(':');
        if (lastColon < 0) {
            return isIpv4(address);
        }
        if (address.indexOf('.') >= 0 && !isIpv4(address.substring(lastColon + 1))) {
            return false;
        }
        try {
            // A colon makes the JDK parse the address as a literal without DNS.
            InetAddress.getByName(address);
            return true;
        } catch (UnknownHostException e) {
            return false;
        }
    }

    private static boolean isIpv4(String address) {
        if (!IPV4.matcher(address).matches()) {
            return false;
        }
        for (String octet : address.split("\\.")) {
            if (Integer.parseInt(octet) > 255) {
                return false;
            }
        }
        return true;
    }
}
