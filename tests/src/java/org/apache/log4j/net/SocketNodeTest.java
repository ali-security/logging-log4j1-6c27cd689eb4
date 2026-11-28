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
import java.io.InvalidClassException;
import java.io.ObjectInputStream;
import java.io.ObjectOutputStream;
import java.io.Serializable;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.util.ArrayList;
import java.util.Hashtable;
import java.util.List;
import java.util.Vector;

import junit.framework.TestCase;

import org.apache.log4j.Hierarchy;
import org.apache.log4j.Level;
import org.apache.log4j.Logger;
import org.apache.log4j.VectorAppender;
import org.apache.log4j.spi.LoggingEvent;
import org.apache.log4j.spi.RootLogger;
import org.apache.log4j.spi.ThrowableInformation;
import org.apache.log4j.xml.XLevel;

/**
 * Tests that {@link SocketNode} (used by {@link SocketServer} and
 * {@link SimpleSocketServer}) only deserializes logging events and refuses
 * arbitrary classes sent by a remote peer (CVE-2019-17571).
 */
public class SocketNodeTest extends TestCase {

  public SocketNodeTest(final String name) {
    super(name);
  }

  protected void setUp() {
    TrackingPayload.deserialized = false;
  }

  /**
   * A serializable class which is not authorized by
   * HardenedLoggingEventInputStream. It records whether its readObject
   * method was ever invoked, i.e. whether it was actually deserialized.
   */
  public static class TrackingPayload implements Serializable {
    private static final long serialVersionUID = 1L;
    static boolean deserialized = false;
    final String data;

    public TrackingPayload(final String data) {
      this.data = data;
    }

    private void readObject(final ObjectInputStream in)
        throws IOException, ClassNotFoundException {
      deserialized = true;
      in.defaultReadObject();
    }
  }

  /**
   * A harmless serializable class used to test additional authorized classes.
   */
  public static class AuthorizedPayload implements Serializable {
    private static final long serialVersionUID = 1L;
    final String data;

    public AuthorizedPayload(final String data) {
      this.data = data;
    }
  }

  private static LoggingEvent createEvent(final Level level,
                                          final String message,
                                          final Throwable t,
                                          final Hashtable properties) {
    Logger logger = Logger.getLogger(SocketNodeTest.class);
    ThrowableInformation ti = null;
    if (t != null) {
      ti = new ThrowableInformation(t, logger);
    }
    LoggingEvent event = new LoggingEvent(SocketNodeTest.class.getName(),
        logger, System.currentTimeMillis(), level, message, "testThread",
        ti, "ndcValue", null, properties);
    // Same side effects as SocketAppender before sending the event.
    event.getLocationInformation();
    event.getThrowableStrRep();
    return event;
  }

  private static byte[] serialize(final Object o) throws IOException {
    ByteArrayOutputStream bos = new ByteArrayOutputStream();
    ObjectOutputStream oos = new ObjectOutputStream(bos);
    oos.writeObject(o);
    oos.close();
    return bos.toByteArray();
  }

  private static Object deserialize(final byte[] bytes)
      throws IOException, ClassNotFoundException {
    HardenedLoggingEventInputStream in =
        new HardenedLoggingEventInputStream(new ByteArrayInputStream(bytes));
    try {
      return in.readObject();
    } finally {
      in.close();
    }
  }

  private static void assertRejected(final byte[] bytes,
                                     final String expectedClassName)
      throws Exception {
    try {
      Object o = deserialize(bytes);
      fail("Expected InvalidClassException, got " + o);
    } catch (InvalidClassException e) {
      String msg = e.getMessage();
      assertTrue("unexpected message: " + msg,
          msg != null && msg.indexOf(expectedClassName) >= 0);
    }
  }

  public void testLoggingEventIsAccepted() throws Exception {
    Hashtable mdc = new Hashtable();
    mdc.put("mdcKey", "mdcValue");
    LoggingEvent event = createEvent(Level.WARN, "hello",
        new Exception("testing"), mdc);

    LoggingEvent copy = (LoggingEvent) deserialize(serialize(event));

    assertEquals(event.getLoggerName(), copy.getLoggerName());
    assertEquals(Level.WARN, copy.getLevel());
    assertEquals("hello", copy.getRenderedMessage());
    assertEquals("testThread", copy.getThreadName());
    assertEquals("ndcValue", copy.getNDC());
    assertEquals("mdcValue", copy.getMDC("mdcKey"));
    assertEquals(event.timeStamp, copy.timeStamp);
    assertEquals(event.getLocationInformation().fullInfo,
        copy.getLocationInformation().fullInfo);
    String[] rep = copy.getThrowableStrRep();
    assertNotNull(rep);
    assertEquals("java.lang.Exception: testing", rep[0]);
  }

  public void testLoggingEventWithCustomLevelIsAccepted() throws Exception {
    LoggingEvent event = createEvent(XLevel.LETHAL, "custom level",
        null, null);

    LoggingEvent copy = (LoggingEvent) deserialize(serialize(event));

    assertSame(XLevel.LETHAL, copy.getLevel());
    assertEquals("custom level", copy.getRenderedMessage());
  }

  public void testUnauthorizedClassIsRejected() throws Exception {
    assertRejected(serialize(new TrackingPayload("x")),
        TrackingPayload.class.getName());
    assertFalse("unauthorized class was deserialized",
        TrackingPayload.deserialized);
  }

  public void testBadPayloadIsRejected() throws Exception {
    // BadPayload.readObject throws IllegalStateException if it is ever
    // deserialized, so an InvalidClassException proves it was refused.
    assertRejected(serialize(new BadPayload("x")),
        BadPayload.class.getName());
  }

  public void testUnauthorizedClassInsideMDCIsRejected() throws Exception {
    // MDC values are serialized as is, so they can carry arbitrary objects.
    Hashtable mdc = new Hashtable();
    mdc.put("aKey", new TrackingPayload("aValue"));
    LoggingEvent event = createEvent(Level.INFO, "hello", null, mdc);

    assertRejected(serialize(event), TrackingPayload.class.getName());
    assertFalse("unauthorized class was deserialized",
        TrackingPayload.deserialized);
  }

  public void testUnauthorizedClassInsideArrayIsRejected() throws Exception {
    Object[] array = new Object[] { "a", new TrackingPayload("x") };

    assertRejected(serialize(array), TrackingPayload.class.getName());
    assertFalse("unauthorized class was deserialized",
        TrackingPayload.deserialized);
  }

  public void testUnauthorizedArrayClassIsRejected() throws Exception {
    TrackingPayload[] array = new TrackingPayload[] { new TrackingPayload("x") };

    assertRejected(serialize(array), "[L" + TrackingPayload.class.getName() + ";");
    assertFalse("unauthorized class was deserialized",
        TrackingPayload.deserialized);
  }

  public void testAdditionalAuthorizedClassIsAccepted() throws Exception {
    List additional = new ArrayList();
    additional.add(AuthorizedPayload.class.getName());
    HardenedLoggingEventInputStream in = new HardenedLoggingEventInputStream(
        new ByteArrayInputStream(serialize(new AuthorizedPayload("ok"))),
        additional);
    try {
      AuthorizedPayload p = (AuthorizedPayload) in.readObject();
      assertEquals("ok", p.data);
    } finally {
      in.close();
    }
  }

  /**
   * Sends a legitimate event followed by an unauthorized object to a
   * SocketNode over a real socket, as a remote attacker would.
   */
  public void testSocketNodeRejectsUnauthorizedClass() throws Exception {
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

      ObjectOutputStream oos = new ObjectOutputStream(client.getOutputStream());
      oos.writeObject(createEvent(Level.INFO, "before", null, null));
      oos.writeObject(new TrackingPayload("x"));
      oos.writeObject(createEvent(Level.INFO, "after", null, null));
      oos.flush();

      SocketNode node = new SocketNode(accepted, hierarchy);
      node.run();
    } finally {
      if (client != null) {
        client.close();
      }
      serverSocket.close();
    }

    assertFalse("unauthorized class was deserialized by SocketNode",
        TrackingPayload.deserialized);
    Vector events = appender.getVector();
    assertEquals(1, events.size());
    assertEquals("before",
        ((LoggingEvent) events.elementAt(0)).getRenderedMessage());
  }
}
