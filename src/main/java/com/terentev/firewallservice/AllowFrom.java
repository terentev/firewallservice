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
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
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
    private static final Pattern HOST_ALLOW_RULE = Pattern.compile("ufw allow from (" + ADDRESS.pattern()
            + ")(?: comment '([^']*)')?");
    private static final int MAX_INPUT_BYTES = 45 + 64 + 2;
    private static final long UFW_CLEANUP_TIMEOUT_NANOS = TimeUnit.SECONDS.toNanos(5);
    private static final long UFW_ADD_TIMEOUT_NANOS = TimeUnit.SECONDS.toNanos(15);

    private record AllowRule(String ip, String comment) {}

    private record RuleUpdate(boolean hasCurrentIp, boolean hasCurrentIpForName, List<AllowRule> previousRules) {}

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
            String prefix = "firewallservice " + name;
            long readDeadline = System.nanoTime() + UFW_CLEANUP_TIMEOUT_NANOS;
            RuleUpdate update;
            try {
                update = findRules(ufw, ip, prefix, readDeadline);
            } catch (IOException e) {
                System.err.println("Could not read UFW rules: " + e.getMessage());
                return 1;
            }

            long cleanupDeadline = readDeadline + UFW_ADD_TIMEOUT_NANOS;
            if (name.contains("router")) {
                if (update.hasCurrentIpForName()) {
                    deletePreviousRules(ufw, update.previousRules(), cleanupDeadline);
                    return 0;
                } else {
                    if (!addRule(ufw, ip, prefix)) {
                        return 1;
                    }
                    deletePreviousRules(ufw, update.previousRules(), cleanupDeadline);
                }
            } else {
                if (update.hasCurrentIpForName()) {
                    deletePreviousRules(ufw, update.previousRules(), cleanupDeadline);
                    return 0;
                } else {
                    if (update.hasCurrentIp()) {
                        deletePreviousRules(ufw, update.previousRules(), cleanupDeadline);
                        return 0;
                    } else {
                        if (!addRule(ufw, ip, prefix)) {
                            return 1;
                        }
                        deletePreviousRules(ufw, update.previousRules(), cleanupDeadline);
                    }
                }
            }
            return 0;
        }
    }

    private static boolean addRule(Path ufw, String ip, String prefix) throws IOException, InterruptedException {
        String comment = prefix + " " + Instant.now().truncatedTo(ChronoUnit.SECONDS);
        long addDeadline = System.nanoTime() + UFW_ADD_TIMEOUT_NANOS;
        return runUfw(ufw, addDeadline, ProcessBuilder.Redirect.DISCARD,
                "allow", "from", ip, "comment", comment);
    }

    private static void deletePreviousRules(Path ufw, List<AllowRule> rules, long deadline)
            throws InterruptedException {
        try {
            for (AllowRule rule : rules) {
                if (!runUfw(ufw, deadline, ProcessBuilder.Redirect.DISCARD,
                        "--force", "delete", "allow", "from", rule.ip(), "comment", rule.comment())) {
                    System.err.println("Could not delete old UFW rule from " + rule.ip());
                }
            }
        } catch (IOException e) {
            System.err.println("UFW rule cleanup failed: " + e.getMessage());
        }
    }

    private static RuleUpdate findRules(Path ufw, String ip, String prefix, long deadline)
            throws IOException, InterruptedException {
        Pattern managedComment = Pattern.compile(Pattern.quote(prefix)
                + "(?: [0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z)?");
        InetAddress currentAddress = InetAddress.ofLiteral(ip);
        boolean ipv6 = ip.indexOf(':') >= 0;
        Path rules = Files.createTempFile("firewallservice-", ".rules");
        try {
            if (!runUfw(ufw, deadline, ProcessBuilder.Redirect.to(rules.toFile()), "show", "added")) {
                throw new IOException("ufw show added failed");
            }
            boolean hasCurrentIp = false;
            boolean hasCurrentIpForName = false;
            var previousRules = new ArrayList<AllowRule>();
            try (var reader = Files.newBufferedReader(rules)) {
                String line;
                while ((line = reader.readLine()) != null) {
                    var match = HOST_ALLOW_RULE.matcher(line);
                    if (!match.matches() || !isNumericAddress(match.group(1))) {
                        continue;
                    }
                    String previousIp = match.group(1);
                    String comment = match.group(2);
                    boolean belongsToName = comment != null && managedComment.matcher(comment).matches();
                    if (ipv6 == (previousIp.indexOf(':') >= 0)
                            && currentAddress.equals(InetAddress.ofLiteral(previousIp))) {
                        hasCurrentIp = true;
                        hasCurrentIpForName |= belongsToName;
                    } else if (belongsToName) {
                        previousRules.add(new AllowRule(previousIp, comment));
                    }
                }
            }
            return new RuleUpdate(hasCurrentIp, hasCurrentIpForName, previousRules);
        } finally {
            try {
                Files.deleteIfExists(rules);
            } catch (IOException e) {
                System.err.println("Could not delete temporary UFW rule listing: " + e.getMessage());
            }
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
