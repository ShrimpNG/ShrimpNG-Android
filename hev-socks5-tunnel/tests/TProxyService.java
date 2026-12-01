package com.v2ray.ang.service;

import android.os.ParcelFileDescriptor;
import android.os.SystemClock;
import android.system.Os;
import java.io.File;
import java.io.FileOutputStream;
import java.nio.charset.StandardCharsets;

/** Exercises the actual JNI library, in a separate process with no app data. */
public final class TProxyService {
    private static native int TProxyStartService(String path, int fd);
    private static native void TProxyStopService();
    private static native long[] TProxyGetStats();

    private static void require(boolean condition, String reason) {
        if (!condition) throw new AssertionError(reason);
    }

    private static void checkReadsTun(ParcelFileDescriptor peer) throws Exception {
        // HEV counts the frame before lwIP rejects the deliberately invalid packet.
        byte[] frame = new byte[20];
        require(Os.write(peer.getFileDescriptor(), frame, 0, frame.length) == frame.length,
                "could not write test frame");
        long deadline = SystemClock.elapsedRealtime() + 2000;
        while (TProxyGetStats()[0] == 0 && SystemClock.elapsedRealtime() < deadline) {
            SystemClock.sleep(10);
        }
        require(TProxyGetStats()[0] == 1, "HEV did not read the TUN frame");
    }

    public static void main(String[] args) {
        try {
            run(new File(args[0]));
        } catch (Throwable failure) {
            failure.printStackTrace(System.err);
            System.exit(1);
        }
        System.exit(0);
    }

    private static void run(File dir) throws Exception {
        System.load(new File(dir, "libhev-socks5-tunnel.so").getAbsolutePath());
        File yaml = new File(dir, "test.yml");
        try (FileOutputStream stream = new FileOutputStream(yaml)) {
            stream.write(("tunnel:\n  mtu: 1500\n  ipv4: 10.10.14.1\n"
                    + "socks5:\n  address: 127.0.0.1\n  port: 10808\n"
                    + "misc:\n  log-level: error\n").getBytes(StandardCharsets.UTF_8));
        }
        ParcelFileDescriptor[] pair = ParcelFileDescriptor.createSocketPair();
        try (ParcelFileDescriptor tun = pair[0]; ParcelFileDescriptor peer = pair[1]) {
            int fd = tun.getFd();
            String path = yaml.getAbsolutePath();
            require(TProxyStartService(path + ".missing", fd) != 0,
                    "native start accepted a missing HEV config");
            TProxyStopService();
            System.out.println("Missing config: rejected; stop returned.");

            require(TProxyStartService(path, Integer.MAX_VALUE) != 0,
                    "native start accepted an invalid TUN descriptor");
            TProxyStopService();
            System.out.println("Invalid TUN descriptor: rejected; stop returned.");

            try (ParcelFileDescriptor file = ParcelFileDescriptor.open(yaml, ParcelFileDescriptor.MODE_READ_ONLY)) {
                require(TProxyStartService(path, file.getFd()) != 0,
                        "native start accepted a descriptor that cannot be polled");
            }
            TProxyStopService();
            System.out.println("Non-pollable descriptor: rejected; stop returned.");

            require(TProxyStartService(path, fd) == 0, "valid HEV startup failed after errors");
            try {
                checkReadsTun(peer);
                require(TProxyStartService(path, peer.getFd()) != 0,
                        "a second interface was accepted while HEV was running");
            } finally {
                TProxyStopService();
            }
            System.out.println("Valid start read a TUN frame and rejected a second start.");

            require(TProxyStartService(path, fd) == 0, "HEV did not restart");
            TProxyStopService();
            TProxyStopService();
            System.out.println("Immediate stop after restart and repeated stop returned.");
        }
    }
}
