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

import junit.framework.TestCase;
import org.apache.log4j.VectorErrorHandler;

import javax.jms.Topic;
import javax.jms.TopicConnectionFactory;
import javax.naming.Context;
import javax.naming.NameNotFoundException;
import javax.naming.NamingException;
import javax.naming.spi.InitialContextFactory;
import java.lang.reflect.InvocationHandler;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.util.Hashtable;
import java.util.Vector;

/**
 * Tests that JMSAppender only performs JNDI lookups in the java: namespace,
 * see CVE-2021-4104.
 */
public class JMSAppenderTest extends TestCase {

    private static final String TCF_NAME = "java:comp/env/jms/TopicConnectionFactory";
    private static final String TOPIC_NAME = "java:comp/env/jms/Topic";
    private static final String LDAP_PAYLOAD = "ldap://127.0.0.1:1389/Exploit";
    private static final String RMI_PAYLOAD = "rmi://127.0.0.1:1099/Exploit";

    /**
     * Names that reached a naming context created by RecordingContextFactory.
     */
    private static final Vector lookups = new Vector();

    public JMSAppenderTest(final String testName) {
        super(testName);
    }

    protected void setUp() {
        lookups.removeAllElements();
    }

    /**
     * Initial context factory handing out contexts that record every lookup
     * and bind stub JMS objects under TCF_NAME and TOPIC_NAME.
     */
    public static final class RecordingContextFactory implements InitialContextFactory {
        public Context getInitialContext(final Hashtable environment) {
            return (Context) stub(Context.class);
        }
    }

    /**
     * Implements naming and JMS interfaces with no-op behavior.
     */
    private static final class StubHandler implements InvocationHandler {
        public Object invoke(final Object proxy, final Method method, final Object[] args)
            throws Throwable {
            String methodName = method.getName();
            if (method.getDeclaringClass() == Object.class) {
                if ("equals".equals(methodName)) {
                    return proxy == args[0] ? Boolean.TRUE : Boolean.FALSE;
                }
                if ("hashCode".equals(methodName)) {
                    return new Integer(System.identityHashCode(proxy));
                }
                return "stub";
            }
            if (method.getDeclaringClass() == Context.class && "lookup".equals(methodName)) {
                String name = String.valueOf(args[0]);
                lookups.addElement(name);
                if (TCF_NAME.equals(name)) {
                    return stub(TopicConnectionFactory.class);
                }
                if (TOPIC_NAME.equals(name)) {
                    return stub(Topic.class);
                }
                throw new NameNotFoundException(name);
            }
            Class returnType = method.getReturnType();
            if (returnType.isInterface() && returnType.getName().startsWith("javax.jms.")) {
                return stub(returnType);
            }
            if (returnType == Boolean.TYPE) {
                return Boolean.FALSE;
            }
            if (returnType == Integer.TYPE) {
                return new Integer(0);
            }
            if (returnType == Long.TYPE) {
                return new Long(0);
            }
            return null;
        }
    }

    private static Object stub(final Class type) {
        return Proxy.newProxyInstance(JMSAppenderTest.class.getClassLoader(),
            new Class[] { type }, new StubHandler());
    }

    private static JMSAppender createAppender(final String tcfBindingName,
                                              final String topicBindingName,
                                              final VectorErrorHandler errorHandler) {
        JMSAppender appender = new JMSAppender();
        appender.setName("jms");
        appender.setInitialContextFactoryName(RecordingContextFactory.class.getName());
        appender.setProviderURL("stub://localhost");
        appender.setTopicConnectionFactoryBindingName(tcfBindingName);
        appender.setTopicBindingName(topicBindingName);
        appender.setErrorHandler(errorHandler);
        return appender;
    }

    private static void assertRestricted(final VectorErrorHandler errorHandler,
                                         final String name) {
        assertEquals(1, errorHandler.size());
        Exception e = errorHandler.getException(0);
        assertTrue("unexpected exception " + e, e instanceof NamingException);
        assertEquals(JNDIUtil.RESTRICTION_MSG + name, e.getMessage());
    }

    private static void assertLookupRejected(final String name) {
        Context ctx = (Context) stub(Context.class);
        try {
            new JMSAppender().lookup(ctx, name);
            fail("lookup of " + name + " should have been rejected");
        } catch (NamingException e) {
            assertEquals(JNDIUtil.RESTRICTION_MSG + name, e.getMessage());
        }
        assertEquals(0, lookups.size());
    }

    /**
     * An ldap: name must never be passed to the naming context.
     */
    public void testLookupRejectsLdapName() {
        assertLookupRejected(LDAP_PAYLOAD);
    }

    /**
     * An rmi: name must never be passed to the naming context.
     */
    public void testLookupRejectsRmiName() {
        assertLookupRejected(RMI_PAYLOAD);
    }

    /**
     * A name outside of the java: namespace must never be passed to the
     * naming context.
     */
    public void testLookupRejectsRelativeName() {
        assertLookupRejected("Exploit");
    }

    /**
     * Names in the java: namespace are still looked up.
     */
    public void testLookupAcceptsJavaNamespace() throws NamingException {
        Context ctx = (Context) stub(Context.class);
        Object result = new JMSAppender().lookup(ctx, TOPIC_NAME);
        assertTrue(result instanceof Topic);
        assertEquals(1, lookups.size());
        assertEquals(TOPIC_NAME, lookups.elementAt(0));
    }

    /**
     * A malicious TopicConnectionFactoryBindingName must not trigger a JNDI request.
     */
    public void testActivateOptionsRejectsTopicConnectionFactoryBindingName() {
        VectorErrorHandler errorHandler = new VectorErrorHandler();
        JMSAppender appender = createAppender(LDAP_PAYLOAD, TOPIC_NAME, errorHandler);
        appender.activateOptions();
        assertEquals(0, lookups.size());
        assertRestricted(errorHandler, LDAP_PAYLOAD);
        assertNull(appender.getTopicConnection());
        appender.close();
    }

    /**
     * A malicious TopicBindingName must not trigger a JNDI request.
     */
    public void testActivateOptionsRejectsTopicBindingName() {
        VectorErrorHandler errorHandler = new VectorErrorHandler();
        JMSAppender appender = createAppender(TCF_NAME, RMI_PAYLOAD, errorHandler);
        appender.activateOptions();
        assertEquals(1, lookups.size());
        assertEquals(TCF_NAME, lookups.elementAt(0));
        assertRestricted(errorHandler, RMI_PAYLOAD);
        assertNull(appender.getTopicPublisher());
        appender.close();
    }

    /**
     * Binding names in the java: namespace still activate the appender.
     */
    public void testActivateOptionsAcceptsJavaNamespaceBindings() {
        VectorErrorHandler errorHandler = new VectorErrorHandler();
        JMSAppender appender = createAppender(TCF_NAME, TOPIC_NAME, errorHandler);
        appender.activateOptions();
        assertEquals(0, errorHandler.size());
        assertEquals(2, lookups.size());
        assertEquals(TCF_NAME, lookups.elementAt(0));
        assertEquals(TOPIC_NAME, lookups.elementAt(1));
        assertNotNull(appender.getTopicPublisher());
        appender.close();
    }
}
