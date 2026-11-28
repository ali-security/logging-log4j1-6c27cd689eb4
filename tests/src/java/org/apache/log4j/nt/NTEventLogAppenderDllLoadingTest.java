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

package org.apache.log4j.nt;

import java.io.File;
import java.net.URL;
import java.net.URLClassLoader;
import java.security.Permission;
import java.util.ArrayList;
import java.util.List;

import junit.framework.TestCase;


/**
 * Tests how the NTEventLogAppender static initializer locates its DLL
 * (DLL preloading / hijacking, sonatype-2010-0053).
 *
 * <p>These tests run on every platform: the static initializer is executed
 * in an isolated class loader while a security manager records, and then
 * vetoes, every attempt to link an NTEventLogAppender native library, so no
 * native code is ever loaded.
 */
public class NTEventLogAppenderDllLoadingTest extends TestCase {

  private static final String APPENDER_CLASS = "org.apache.log4j.nt.NTEventLogAppender";

  private static final String DLL_PATH_PROPERTY = "log4j.nteventlog.dll.path";

  private String originalDllPath;

  public NTEventLogAppenderDllLoadingTest(final String name) {
    super(name);
  }

  public void setUp() {
    originalDllPath = System.getProperty(DLL_PATH_PROPERTY);
    System.getProperties().remove(DLL_PATH_PROPERTY);
  }

  public void tearDown() {
    if (originalDllPath != null) {
      System.setProperty(DLL_PATH_PROPERTY, originalDllPath);
    } else {
      System.getProperties().remove(DLL_PATH_PROPERTY);
    }
  }

  /**
   * When log4j.nteventlog.dll.path names an existing DLL by absolute path,
   * that exact file must be the first library linked, before any search of
   * the PATH, the current directory or java.library.path where a planted
   * DLL could be picked up instead.
   */
  public void testConfiguredAbsolutePathIsLoadedBeforeLibrarySearch() throws Exception {
    File dll = File.createTempFile("NTEventLogAppender", ".dll");
    dll.deleteOnExit();
    try {
      String absolutePath = dll.getAbsolutePath();
      System.setProperty(DLL_PATH_PROPERTY, absolutePath);
      List links = initializeAppenderClass();
      assertFalse("no native library load was attempted", links.isEmpty());
      assertEquals("DLL must be loaded from the configured absolute path first",
          absolutePath, links.get(0));
    } finally {
      dll.delete();
    }
  }

  /**
   * Surrounding whitespace in the configured path is ignored.
   */
  public void testConfiguredAbsolutePathIsTrimmed() throws Exception {
    File dll = File.createTempFile("NTEventLogAppender", ".dll");
    dll.deleteOnExit();
    try {
      String absolutePath = dll.getAbsolutePath();
      System.setProperty(DLL_PATH_PROPERTY, "  " + absolutePath + "  ");
      List links = initializeAppenderClass();
      assertFalse("no native library load was attempted", links.isEmpty());
      assertEquals(absolutePath, links.get(0));
    } finally {
      dll.delete();
    }
  }

  /**
   * Without the property, the appender keeps resolving the DLL through the
   * library search path as before.
   */
  public void testLibrarySearchUsedWhenPropertyNotSet() throws Exception {
    List links = initializeAppenderClass();
    assertFalse("no native library load was attempted", links.isEmpty());
    assertEquals(archLibraryName(), links.get(0));
    assertNoAbsoluteLoad(links);
  }

  /**
   * A relative path would be resolved against the current directory, which
   * is exactly what DLL preloading abuses; it must never be loaded directly.
   */
  public void testRelativeConfiguredPathIsNotLoaded() throws Exception {
    System.setProperty(DLL_PATH_PROPERTY, "NTEventLogAppender.dll");
    List links = initializeAppenderClass();
    assertFalse("no native library load was attempted", links.isEmpty());
    assertFalse("relative path must not be loaded",
        links.contains("NTEventLogAppender.dll"));
    assertEquals(archLibraryName(), links.get(0));
    assertNoAbsoluteLoad(links);
  }

  /**
   * An absolute path to a missing file is ignored and the library search
   * path is used instead.
   */
  public void testMissingConfiguredPathIsNotLoaded() throws Exception {
    String missingPath = new File(System.getProperty("java.io.tmpdir"),
        "no_such_NTEventLogAppender.dll").getAbsolutePath();
    System.setProperty(DLL_PATH_PROPERTY, missingPath);
    List links = initializeAppenderClass();
    assertFalse("no native library load was attempted", links.isEmpty());
    assertFalse("missing file must not be loaded", links.contains(missingPath));
    assertEquals(archLibraryName(), links.get(0));
  }

  private static String archLibraryName() {
    return "NTEventLogAppender." + System.getProperty("os.arch");
  }

  private static void assertNoAbsoluteLoad(final List links) {
    for (int i = 0; i < links.size(); i++) {
      String lib = (String) links.get(i);
      assertFalse("unexpected absolute library load: " + lib,
          new File(lib).isAbsolute());
    }
  }

  /**
   * Runs the NTEventLogAppender static initializer in a fresh class loader
   * and returns the native libraries it tried to link, in order.
   */
  private List initializeAppenderClass() throws Exception {
    Class appenderClass = Class.forName(APPENDER_CLASS, false,
        NTEventLogAppenderDllLoadingTest.class.getClassLoader());
    URL location = appenderClass.getProtectionDomain().getCodeSource().getLocation();
    ClassLoader isolated = new URLClassLoader(new URL[] { location }, null);

    RecordingSecurityManager recorder = new RecordingSecurityManager();
    SecurityManager previous = System.getSecurityManager();
    System.setSecurityManager(recorder);
    try {
      Class.forName(APPENDER_CLASS, true, isolated);
    } catch (ExceptionInInitializerError expected) {
      // the recorder vetoes the library search path load
    } catch (UnsatisfiedLinkError expected) {
    } finally {
      System.setSecurityManager(previous);
    }
    return recorder.getLinks();
  }

  /**
   * Security manager that permits everything but records and vetoes
   * attempts to link an NTEventLogAppender native library.
   */
  private static final class RecordingSecurityManager extends SecurityManager {
    private final List links = new ArrayList();

    public void checkPermission(final Permission perm) {
    }

    public void checkPermission(final Permission perm, final Object context) {
    }

    public void checkLink(final String lib) {
      if (lib != null && lib.indexOf("NTEventLogAppender") != -1) {
        synchronized (links) {
          links.add(lib);
        }
        throw new SecurityException("native library load vetoed by test: " + lib);
      }
    }

    List getLinks() {
      synchronized (links) {
        return new ArrayList(links);
      }
    }
  }
}
