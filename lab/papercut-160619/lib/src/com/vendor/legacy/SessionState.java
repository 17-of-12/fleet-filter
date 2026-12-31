package com.vendor.legacy;

/*
 * The object the CVE-2026-160619 victim deserialises, and the reason the two arms differ.
 *
 * CWE-502 is "the application deserialises untrusted data from an area the attacker can control and
 * executes/uses it". The consequence depends on what the deserialised class does. PaperCut's device
 * integration took its byte stream from the network and handed it to ObjectInputStream; the exploit
 * then matters because of the classes on the Application Server's classpath (in the wild, the
 * commons-collections gadget family; see lab/apps/papercut.md for why this lab does not ship one).
 *
 * This class stands for "a class on the server's classpath that a device response should never be":
 * its readObject() runs a command field, which is the strongest observable an exploit can produce -
 * it turns "the body was parsed" into "the body was executed".
 *
 *   - the vulnerable arm installs no ObjectInputFilter, so this class resolves and readObject runs;
 *   - the patched arm installs the filter 26.0.8-style, listing the classes the endpoint is allowed
 *     to accept (java.*, byte[], and the app's own com.papercut.mf. types). This class is not on the
 *     list, so readObject is refused with java.io.InvalidClassException ... filter status: REJECTED
 *     and nothing runs.
 *
 * Both arms ship this class file, so the 200-vs-400 answer cannot be explained by the class being
 * missing on the patched arm: the only difference between the images is the filter.
 */

import java.io.IOException;
import java.io.ObjectInputStream;
import java.io.Serializable;

public final class SessionState implements Serializable {

    private static final long serialVersionUID = 1L;

    private final String command;

    public SessionState(String command) {
        this.command = command;
    }

    public String getCommand() {
        return command;
    }

    /** The sink the CVE is about: the object graph is trusted, so its readObject runs. */
    // Runtime.exec(String) is deprecated since JDK 18 in favour of ProcessBuilder; the deprecated
    // form is the one real gadget chains use, so the lab keeps it and says why rather than quietly
    // modernising the sink the CVE is about.
    @SuppressWarnings("deprecation")
    private void readObject(ObjectInputStream in) throws IOException, ClassNotFoundException {
        in.defaultReadObject();
        // A real gadget would rebuild a map or a proxy here and end up invoking attacker-chosen code.
        // This one runs the command the serialised form carried, which is observable from outside the
        // JVM and is exactly what "code execution as the application server" means in the advisory.
        if (command != null && !command.isEmpty()) {
            Runtime.getRuntime().exec(command);
        }
    }
}
