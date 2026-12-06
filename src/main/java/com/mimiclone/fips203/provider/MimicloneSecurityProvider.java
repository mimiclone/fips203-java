package com.mimiclone.fips203.provider;

import com.mimiclone.fips203.ParameterSet;
import com.mimiclone.fips203.key.gen.provider.MLKEMKeyGenerationProvider;
import com.mimiclone.fips203.key.provider.MLKEMKeyFactoryProvider;

import java.io.Serial;
import java.security.NoSuchAlgorithmException;
import java.security.Provider;
import java.security.ProviderException;
import java.security.Security;
import java.util.List;

/**
 * The Mimiclone JCA security provider, offering ML-KEM (FIPS 203) through the standard JCA APIs.
 * <p>
 * Services, registered under the same names as the JDK's built-in ML-KEM (JDK 24+):
 * <table>
 *   <caption>Registered services</caption>
 *   <tr><th>Type</th><th>Algorithms</th></tr>
 *   <tr><td>{@code KeyPairGenerator}</td><td rowspan="3">{@code ML-KEM} (defaults to ML-KEM-768),
 *       {@code ML-KEM-512}, {@code ML-KEM-768}, {@code ML-KEM-1024}; the last three are also aliased by their
 *       object identifiers ({@code 2.16.840.1.101.3.4.4.1}..{@code .3}, with or without an {@code OID.}
 *       prefix)</td></tr>
 *   <tr><td>{@code KEM}</td></tr>
 *   <tr><td>{@code KeyFactory}</td></tr>
 * </table>
 * <p>
 * Usage:
 * <pre>{@code
 *   Security.addProvider(new MimicloneSecurityProvider());
 *   KeyPair keyPair = KeyPairGenerator.getInstance("ML-KEM-768", "Mimiclone").generateKeyPair();
 *   KEM kem = KEM.getInstance("ML-KEM", "Mimiclone");
 *   KEM.Encapsulated sent = kem.newEncapsulator(keyPair.getPublic()).encapsulate();
 *   SecretKey received = kem.newDecapsulator(keyPair.getPrivate()).decapsulate(sent.encapsulation());
 * }</pre>
 * The provider is also listed in {@code META-INF/services/java.security.Provider}, so it can be configured
 * by name in a {@code java.security} file.
 */
public final class MimicloneSecurityProvider extends Provider {

    @Serial
    private static final long serialVersionUID = 1L;

    public static final String PROVIDER_NAME = "Mimiclone";
    private static final String PROVIDER_VERSION = "1.0.1";
    private static final String PROVIDER_INFO = "Mimiclone Provider " +
            "(ML-KEM-512/ML-KEM-768/ML-KEM-1024: KeyPairGenerator, KEM, KeyFactory)";

    /** The generic algorithm name, which applies to all three parameter sets. */
    public static final String ML_KEM = "ML-KEM";

    private static final String TYPE_KEY_PAIR_GENERATOR = "KeyPairGenerator";
    private static final String TYPE_KEM = "KEM";
    private static final String TYPE_KEY_FACTORY = "KeyFactory";

    /** A service that creates its SPI for a given parameter set (null for the generic {@code "ML-KEM"}). */
    private static final class MLKEMService extends Provider.Service {

        private final ParameterSet parameterSet;

        MLKEMService(Provider provider, String type, String algorithm, String className, List<String> aliases,
                     ParameterSet parameterSet) {
            super(provider, type, algorithm, className, aliases, null);
            this.parameterSet = parameterSet;
        }

        @Override
        public Object newInstance(Object constructorParameter) throws NoSuchAlgorithmException {
            if (constructorParameter != null) {
                throw new NoSuchAlgorithmException("Constructor parameter not used with " + getType() + " engines");
            }
            return switch (getType()) {
                case TYPE_KEY_PAIR_GENERATOR -> new MLKEMKeyGenerationProvider(parameterSet);
                case TYPE_KEM -> new MLKEMProvider(parameterSet);
                case TYPE_KEY_FACTORY -> new MLKEMKeyFactoryProvider(parameterSet);
                default -> throw new ProviderException("No implementation for " + getType() + " " + getAlgorithm());
            };
        }
    }

    public MimicloneSecurityProvider() {
        super(PROVIDER_NAME, PROVIDER_VERSION, PROVIDER_INFO);

        register(TYPE_KEY_PAIR_GENERATOR, MLKEMKeyGenerationProvider.class.getName());
        register(TYPE_KEM, MLKEMProvider.class.getName());
        register(TYPE_KEY_FACTORY, MLKEMKeyFactoryProvider.class.getName());
    }

    private void register(String type, String className) {
        putService(new MLKEMService(this, type, ML_KEM, className, List.of(), null));
        for (ParameterSet parameterSet : ParameterSet.values()) {
            String oid = parameterSet.getObjectIdentifier();
            putService(new MLKEMService(this, type, parameterSet.getName(), className,
                    List.of(oid, "OID." + oid), parameterSet));
        }
    }

    /**
     * Convenience for {@code Security.addProvider(new MimicloneSecurityProvider())}.
     *
     * @return the preference position the provider was added at, or -1 if a provider named
     *         {@value #PROVIDER_NAME} was already installed
     */
    public static int install() {
        return Security.addProvider(new MimicloneSecurityProvider());
    }
}
