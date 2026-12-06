package com.mimiclone.fips203.provider;

import com.mimiclone.fips203.ParameterSet;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import javax.crypto.KEM;
import java.security.KeyFactory;
import java.security.KeyPairGenerator;
import java.security.Provider;
import java.security.PublicKey;
import java.security.Security;
import java.util.ServiceLoader;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

public class MimicloneSecurityProviderTests {

    @BeforeAll
    public static void install() {
        ProviderTestSupport.install();
    }

    @Test
    public void providerIsInstalled() {
        Provider provider = Security.getProvider(MimicloneSecurityProvider.PROVIDER_NAME);
        assertNotNull(provider);
        assertTrue(provider.getInfo().contains("ML-KEM"));
    }

    @Test
    public void everyServiceIsRegisteredUnderNameAndOidAliases() throws Exception {
        Provider provider = Security.getProvider(MimicloneSecurityProvider.PROVIDER_NAME);
        for (String type : new String[] {"KeyPairGenerator", "KEM", "KeyFactory"}) {
            assertNotNull(provider.getService(type, "ML-KEM"), type + " ML-KEM");
            for (ParameterSet parameterSet : ParameterSet.values()) {
                assertNotNull(provider.getService(type, parameterSet.getName()), type + " " + parameterSet.getName());
                assertNotNull(provider.getService(type, parameterSet.getObjectIdentifier()), type + " OID " + parameterSet.getName());
                assertNotNull(provider.getService(type, "OID." + parameterSet.getObjectIdentifier()), type + " OID. " + parameterSet.getName());
            }
        }
    }

    @Test
    public void servicesAreReachableThroughTheJcaFactories() throws Exception {
        for (ParameterSet parameterSet : ParameterSet.values()) {
            assertEquals(ProviderTestSupport.PROVIDER, KeyPairGenerator.getInstance(parameterSet.getObjectIdentifier(), ProviderTestSupport.PROVIDER).getProvider().getName());
            PublicKey publicKey = KeyPairGenerator.getInstance(parameterSet.getName(), ProviderTestSupport.PROVIDER).generateKeyPair().getPublic();
            assertEquals(ProviderTestSupport.PROVIDER, KEM.getInstance(parameterSet.getName(), ProviderTestSupport.PROVIDER).newEncapsulator(publicKey).providerName());
            assertEquals(ProviderTestSupport.PROVIDER, KeyFactory.getInstance("OID." + parameterSet.getObjectIdentifier(), ProviderTestSupport.PROVIDER).getProvider().getName());
        }
    }

    @Test
    public void providerIsDiscoverableThroughServiceLoader() {
        boolean found = ServiceLoader.load(Provider.class).stream()
                .anyMatch(p -> p.type() == MimicloneSecurityProvider.class);
        assertTrue(found, "META-INF/services/java.security.Provider should list MimicloneSecurityProvider");
    }
}
