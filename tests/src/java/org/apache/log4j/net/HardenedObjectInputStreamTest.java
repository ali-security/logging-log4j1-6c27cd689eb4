/*
 * Licensed to the Apache Software Foundation (ASF) under one or more
 * contributor license agreements.  See the NOTICE file distributed with
 * this work for additional information regarding copyright ownership.
 * The ASF licenses this file to You under the Apache License, Version 2.0
 * (the "License"); you may not use this file except in compliance with
 * the License.  You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package org.apache.log4j.net;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InvalidObjectException;
import java.io.ObjectOutputStream;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.util.HashSet;
import java.util.Hashtable;
import java.util.Set;
import java.util.Vector;

import junit.framework.TestCase;

import org.apache.log4j.Hierarchy;
import org.apache.log4j.Level;
import org.apache.log4j.Logger;
import org.apache.log4j.VectorAppender;
import org.apache.log4j.spi.LoggingEvent;
import org.apache.log4j.spi.RootLogger;

/**
 * Tests for {@link HardenedObjectInputStream} collection count limiting
 * that mitigates CVE-2023-26464.
 *
 * CVE-2023-26464: Deeply nested hash-based collection structures cause
 * exponential hashCode() computation during deserialization, leading
 * to Denial of Service. The fix limits the total number of Map/Collection
 * instances that can be deserialized in a single object graph.
 */
public class HardenedObjectInputStreamTest extends TestCase {

    private byte[] serialize(Object obj) throws IOException {
        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        ObjectOutputStream oos = new ObjectOutputStream(bos);
        oos.writeObject(obj);
        oos.close();
        return bos.toByteArray();
    }

    /**
     * CVE-2023-26464: The exact attack payload from the logback advisory.
     * Deeply nested HashSet structures that cause exponential hashCode()
     * computation. The collection count limit must reject this before
     * the computation becomes dangerous.
     */
    public void testDeeplyNestedHashSetRejected() throws Exception {
        // Build the CVE-2023-26464 attack payload: deeply nested HashSets
        // that form a DAG causing O(2^N) hashCode() computation
        Set root = new HashSet();
        Set s1 = root;
        Set s2 = new HashSet();
        for (int i = 0; i < 100; i++) {
            Set t1 = new HashSet();
            Set t2 = new HashSet();
            t1.add("foo");
            s1.add(t1);
            s1.add(t2);
            s2.add(t1);
            s2.add(t2);
            s1 = t1;
            s2 = t2;
        }
        byte[] serialized = serialize(root);

        ByteArrayInputStream bis = new ByteArrayInputStream(serialized);
        String[] whitelist = new String[0];
        HardenedObjectInputStream hois = new HardenedObjectInputStream(bis, whitelist);

        try {
            hois.readObject();
            fail("Deeply nested HashSet should be rejected due to collection count limit");
        } catch (InvalidObjectException e) {
            // Our resolveObject-based collection count limit caught it (pre-JDK 9)
            assertTrue("Should mention collection limit",
                    e.getMessage().indexOf("collection") >= 0);
        } catch (java.io.InvalidClassException e) {
            // On JDK 9+, the built-in ObjectInputFilter may reject it first
            // with "filter status: REJECTED". Either way, the attack is blocked.
        } finally {
            hois.close();
        }
    }

    /**
     * A moderate number of nested collections (within the limit) should
     * still be allowed. This tests that normal LoggingEvent-like payloads
     * with a few Hashtables work fine.
     */
    public void testModerateCollectionsAllowed() throws Exception {
        // Simulate a LoggingEvent with MDC (Hashtable) containing a few entries
        Hashtable mdc = new Hashtable();
        mdc.put("user", "alice");
        mdc.put("session", "abc123");
        mdc.put("requestId", "req-456");
        byte[] serialized = serialize(mdc);

        ByteArrayInputStream bis = new ByteArrayInputStream(serialized);
        String[] whitelist = new String[0];
        HardenedObjectInputStream hois = new HardenedObjectInputStream(bis, whitelist);

        Object result = hois.readObject();
        assertTrue(result instanceof Hashtable);
        assertEquals("alice", ((Hashtable) result).get("user"));
        hois.close();
    }

    /**
     * Simple non-collection objects should work unaffected.
     */
    public void testStringAllowed() throws Exception {
        byte[] serialized = serialize("hello world");

        ByteArrayInputStream bis = new ByteArrayInputStream(serialized);
        String[] whitelist = new String[0];
        HardenedObjectInputStream hois = new HardenedObjectInputStream(bis, whitelist);

        assertEquals("hello world", hois.readObject());
        hois.close();
    }

    /**
     * Builds the CVE-2023-26464 payload: nested HashSets sharing their
     * children so that hashCode() costs O(2^depth) once deserialized.
     */
    private static Set createNestedSetPayload(int depth) {
        Set root = new HashSet();
        Set s1 = root;
        Set s2 = new HashSet();
        for (int i = 0; i < depth; i++) {
            Set t1 = new HashSet();
            Set t2 = new HashSet();
            t1.add("foo");
            s1.add(t1);
            s1.add(t2);
            s2.add(t1);
            s2.add(t2);
            s1 = t1;
            s2 = t2;
        }
        return root;
    }

    private static LoggingEvent createEvent(String message, Hashtable mdc) {
        Logger logger = Logger.getLogger(HardenedObjectInputStreamTest.class);
        return new LoggingEvent(HardenedObjectInputStreamTest.class.getName(),
                logger, System.currentTimeMillis(), Level.INFO, message,
                "testThread", null, "ndcValue", null, mdc);
    }

    /**
     * CVE-2023-26464 via the MDC of a LoggingEvent, read the way SocketNode
     * and the chainsaw LoggingReceiver read events from the wire.
     */
    public void testNestedCollectionsInLoggingEventMdcRejected() throws Exception {
        Hashtable mdc = new Hashtable();
        mdc.put("payload", createNestedSetPayload(100));
        byte[] serialized = serialize(createEvent("attack", mdc));

        HardenedLoggingEventInputStream hleis = new HardenedLoggingEventInputStream(
                new ByteArrayInputStream(serialized));
        try {
            hleis.readAdaptedObject();
            fail("Nested collections inside the MDC should be rejected");
        } catch (InvalidObjectException e) {
            assertTrue("Should mention collection limit",
                    e.getMessage().indexOf("collection") >= 0);
        } finally {
            hleis.close();
        }
    }

    /**
     * Each event read with readAdaptedObject gets its own collection budget,
     * so a long lived connection carrying many events with an MDC still works.
     */
    public void testReadAdaptedObjectResetsCollectionBudgetPerEvent() throws Exception {
        int eventCount = HardenedObjectInputStream.MAX_COLLECTION_COUNT + 8;
        ByteArrayOutputStream bos = new ByteArrayOutputStream();
        ObjectOutputStream oos = new ObjectOutputStream(bos);
        for (int i = 0; i < eventCount; i++) {
            Hashtable mdc = new Hashtable();
            mdc.put("requestId", "req-" + i);
            oos.writeObject(createEvent("event " + i, mdc));
        }
        oos.close();

        HardenedLoggingEventInputStream hleis = new HardenedLoggingEventInputStream(
                new ByteArrayInputStream(bos.toByteArray()));
        try {
            for (int i = 0; i < eventCount; i++) {
                LoggingEvent event = (LoggingEvent) hleis.readAdaptedObject();
                assertEquals("event " + i, event.getRenderedMessage());
                assertEquals("req-" + i, event.getMDC("requestId"));
            }
        } finally {
            hleis.close();
        }
    }

    /**
     * Sends the CVE-2023-26464 payload to a SocketNode over a real socket, as
     * a remote attacker would. The node must drop the connection quickly
     * instead of spinning on hashCode() forever.
     */
    public void testSocketNodeRejectsNestedCollections() throws Exception {
        Hierarchy hierarchy = new Hierarchy(new RootLogger(Level.DEBUG));
        VectorAppender appender = new VectorAppender();
        hierarchy.getRootLogger().addAppender(appender);

        ServerSocket serverSocket =
                new ServerSocket(0, 1, InetAddress.getByName("127.0.0.1"));
        Socket client = null;
        try {
            client = new Socket(serverSocket.getInetAddress(),
                    serverSocket.getLocalPort());
            Socket accepted = serverSocket.accept();

            Hashtable mdc = new Hashtable();
            mdc.put("payload", createNestedSetPayload(100));
            ObjectOutputStream oos = new ObjectOutputStream(client.getOutputStream());
            oos.writeObject(createEvent("before", null));
            oos.writeObject(createEvent("attack", mdc));
            oos.writeObject(createEvent("after", null));
            oos.flush();

            Thread nodeThread = new Thread(new SocketNode(accepted, hierarchy));
            nodeThread.setDaemon(true);
            nodeThread.start();
            nodeThread.join(30000);
            assertFalse("SocketNode is still deserializing the nested collections",
                    nodeThread.isAlive());
        } finally {
            if (client != null) {
                client.close();
            }
            serverSocket.close();
        }

        Vector events = appender.getVector();
        assertEquals(1, events.size());
        assertEquals("before",
                ((LoggingEvent) events.elementAt(0)).getRenderedMessage());
    }
}
