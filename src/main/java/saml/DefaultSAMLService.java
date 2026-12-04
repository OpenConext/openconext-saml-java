package saml;

import jakarta.servlet.http.HttpServletResponse;
import lombok.SneakyThrows;
import net.shibboleth.shared.resolver.CriteriaSet;
import net.shibboleth.shared.xml.SerializeSupport;
import net.shibboleth.shared.xml.impl.BasicParserPool;
import org.apache.commons.io.IOUtils;
import org.apache.commons.lang3.StringUtils;
import org.apache.commons.text.StringEscapeUtils;
import org.apache.xml.security.exceptions.XMLSecurityException;
import org.apache.xml.security.signature.SignedInfo;
import org.apache.xml.security.signature.XMLSignature;
import org.opensaml.core.config.ConfigurationService;
import org.opensaml.core.config.InitializationService;
import org.opensaml.core.criterion.EntityIdCriterion;
import org.opensaml.core.xml.XMLObject;
import org.opensaml.core.xml.config.XMLObjectProviderRegistry;
import org.opensaml.core.xml.config.XMLObjectProviderRegistrySupport;
import org.opensaml.core.xml.io.Marshaller;
import org.opensaml.core.xml.io.UnmarshallerFactory;
import org.opensaml.core.xml.schema.XSString;
import org.opensaml.core.xml.schema.impl.XSStringBuilder;
import org.opensaml.core.xml.util.XMLObjectSupport;
import org.opensaml.saml.common.SAMLVersion;
import org.opensaml.saml.common.SignableSAMLObject;
import org.opensaml.saml.common.xml.SAMLConstants;
import org.opensaml.saml.ext.saml2mdui.Description;
import org.opensaml.saml.ext.saml2mdui.DisplayName;
import org.opensaml.saml.ext.saml2mdui.Logo;
import org.opensaml.saml.ext.saml2mdui.UIInfo;
import org.opensaml.saml.saml2.core.*;
import org.opensaml.saml.saml2.metadata.*;
import org.opensaml.saml.saml2.metadata.Extensions;
import org.opensaml.saml.security.impl.SAMLSignatureProfileValidator;
import org.opensaml.security.credential.Credential;
import org.opensaml.security.credential.UsageType;
import org.opensaml.security.credential.impl.KeyStoreCredentialResolver;
import org.opensaml.security.criteria.UsageCriterion;
import org.opensaml.security.x509.BasicX509Credential;
import org.opensaml.xmlsec.SignatureSigningParameters;
import org.opensaml.xmlsec.config.impl.DefaultSecurityConfigurationBootstrap;
import org.opensaml.xmlsec.crypto.XMLSigningUtil;
import org.opensaml.xmlsec.keyinfo.KeyInfoGenerator;
import org.opensaml.xmlsec.keyinfo.NamedKeyInfoGeneratorManager;
import org.opensaml.xmlsec.keyinfo.impl.X509KeyInfoGeneratorFactory;
import org.opensaml.xmlsec.signature.Signature;
import org.opensaml.xmlsec.signature.X509Certificate;
import org.opensaml.xmlsec.signature.impl.SignatureImpl;
import org.opensaml.xmlsec.signature.support.*;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.w3c.dom.Document;
import org.w3c.dom.Element;
import saml.crypto.KeyStoreLocator;
import saml.crypto.X509Utilities;
import saml.model.*;
import saml.parser.EncodingUtils;
import saml.parser.OpenSamlVelocityEngine;

import javax.xml.namespace.QName;
import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.StringWriter;
import java.net.URI;
import java.net.URLDecoder;
import java.nio.charset.Charset;
import java.security.KeyStore;
import java.time.Duration;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Base64;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.stream.Collectors;

import static java.lang.Boolean.FALSE;
import static java.lang.Boolean.TRUE;
import static java.nio.charset.StandardCharsets.UTF_8;
import static org.opensaml.saml.common.xml.SAMLConstants.SAML20P_NS;
import static org.opensaml.saml.common.xml.SAMLConstants.SAML2_POST_BINDING_URI;
import static saml.parser.EncodingUtils.deflatedBase64encoded;


public class DefaultSAMLService implements SAMLService {

    static {
        java.security.Security.addProvider(
                new org.bouncycastle.jce.provider.BouncyCastleProvider()
        );
    }

    public static final String authnContextClassRefPassword = AuthnContext.PASSWORD_AUTHN_CTX;
    public static final String authnContextClassRefUnspecified = AuthnContext.UNSPECIFIED_AUTHN_CTX;

    private static final Logger LOG = LoggerFactory.getLogger(DefaultSAMLService.class);

    private static final String SAML_REQUEST = "SAMLRequest";
    private static final String RELAY_STATE = "RelayState";
    private static final String SIG_ALG = "SigAlg";
    private static final String SIGNATURE = "Signature";
    private static final Set<String> REDIRECT_PARAMETERS = Set.of(SAML_REQUEST, RELAY_STATE, SIG_ALG, SIGNATURE);
    //SHA-1 based algorithms are not accepted, neither for the detached signature of the HTTP-Redirect binding nor
    //for an enveloped XML signature
    private static final Set<String> ALLOWED_SIGNATURE_ALGORITHMS = Set.of(
            SignatureConstants.ALGO_ID_SIGNATURE_RSA_SHA256,
            SignatureConstants.ALGO_ID_SIGNATURE_RSA_SHA384,
            SignatureConstants.ALGO_ID_SIGNATURE_RSA_SHA512,
            SignatureConstants.ALGO_ID_SIGNATURE_ECDSA_SHA256,
            SignatureConstants.ALGO_ID_SIGNATURE_ECDSA_SHA384,
            SignatureConstants.ALGO_ID_SIGNATURE_ECDSA_SHA512
    );
    private static final Set<String> ALLOWED_DIGEST_ALGORITHMS = Set.of(
            SignatureConstants.ALGO_ID_DIGEST_SHA256,
            SignatureConstants.ALGO_ID_DIGEST_SHA384,
            SignatureConstants.ALGO_ID_DIGEST_SHA512
    );

    private final OpenSamlVelocityEngine velocityEngine = new OpenSamlVelocityEngine();
    private final SAMLSignatureProfileValidator samlSignatureProfileValidator = new SAMLSignatureProfileValidator();
    private final BasicParserPool parserPool;
    private final Map<String, SAMLServiceProvider> serviceProviders = new HashMap<>();
    private final SAMLConfiguration configuration;
    private final Duration skewTime = Duration.ofMinutes(5);
    private final Credential signingCredential;

    @SneakyThrows
    public DefaultSAMLService(SAMLConfiguration configuration) {
        SAMLIdentityProvider identityProvider = configuration.getIdentityProvider();
        String entityId = identityProvider.getEntityId();
        String secret = UUID.randomUUID().toString();
        KeyStore keyStore = KeyStoreLocator.createKeyStore(
                entityId,
                identityProvider.getCertificate(),
                identityProvider.getPrivateKey(),
                secret
        );
        KeyStoreCredentialResolver resolver = new KeyStoreCredentialResolver(keyStore, Map.of(entityId, secret), UsageType.SIGNING);
        this.signingCredential = resolver.resolveSingle(new CriteriaSet(new EntityIdCriterion(entityId), new UsageCriterion(UsageType.SIGNING)));

        this.parserPool = new BasicParserPool();
        this.configuration = configuration;
        //Must first bootstrap before we can parse service-providers
        bootstrap();
        //Prevent null-pointer when the SP is down, will lazily retry when actually using this SP
        configuration.getServiceProviders()
                .forEach(serviceProvider -> this.serviceProviders.put(
                        serviceProvider.getEntityId(),
                        this.resolveSigningCredential(serviceProvider)));
    }

    @SneakyThrows
    private void bootstrap() {
        parserPool.setMaxPoolSize(50);
        parserPool.setCoalescing(true);
        parserPool.setExpandEntityReferences(false);
        parserPool.setIgnoreComments(true);
        parserPool.setIgnoreElementContentWhitespace(true);
        parserPool.setNamespaceAware(true);
        parserPool.setSchema(null);
        parserPool.setDTDValidating(false);
        parserPool.setXincludeAware(false);

        Map<String, Object> builderAttributes = new HashMap<>();
        parserPool.setBuilderAttributes(builderAttributes);

        Map<String, Boolean> parserBuilderFeatures = getParserBuilderFeatures();
        parserPool.setBuilderFeatures(parserBuilderFeatures);

        parserPool.initialize();

        InitializationService.initialize();

        synchronized (ConfigurationService.class) {
            XMLObjectProviderRegistry registry = ConfigurationService.get(XMLObjectProviderRegistry.class);
            registry.setParserPool(parserPool);
        }
    }

    private UnmarshallerFactory getUnmarshallerFactory() {
        return XMLObjectProviderRegistrySupport.getUnmarshallerFactory();
    }

    private static Map<String, Boolean> getParserBuilderFeatures() {
        Map<String, Boolean> parserBuilderFeatures = new HashMap<>();
        parserBuilderFeatures.put("http://apache.org/xml/features/disallow-doctype-decl", TRUE);
        parserBuilderFeatures.put("http://javax.xml.XMLConstants/feature/secure-processing", TRUE);
        parserBuilderFeatures.put("http://xml.org/sax/features/external-general-entities", FALSE);
        parserBuilderFeatures.put("http://apache.org/xml/features/validation/schema/normalized-value", FALSE);
        parserBuilderFeatures.put("http://xml.org/sax/features/external-parameter-entities", FALSE);
        parserBuilderFeatures.put("http://apache.org/xml/features/dom/defer-node-expansion", FALSE);
        return parserBuilderFeatures;
    }

    private void validateSignature(SignableSAMLObject target, Credential credential, boolean signatureRequired) {
        this.validateSignature(target, credential == null ? List.of() : List.of(credential), signatureRequired);
    }

    /**
     * Validates the enveloped signature with the credentials, it is valid if one of the credentials validates
     */
    @SneakyThrows
    private void validateSignature(SignableSAMLObject target, List<Credential> credentials, boolean signatureRequired) {
        Signature signature = target.getSignature();
        if (signature == null) {
            if (signatureRequired) {
                throw new SignatureException("Signature element not found.");
            }
            return;
        }
        //The docs state that implementations of SignaturePrevalidator do NOT perform the actual cryptographic validation of the signature against key material.
        this.samlSignatureProfileValidator.validate(signature);
        //SignatureValidator does not apply an algorithm policy, so weak algorithms must be rejected here
        validateSignatureAlgorithms(signature);
        //For the actual cryptographic validation.
        SignatureException lastException = new SignatureException("No signing credential to validate the signature");
        for (Credential credential : credentials) {
            try {
                SignatureValidator.validate(signature, credential);
                return;
            } catch (SignatureException e) {
                lastException = e;
            }
        }
        throw lastException;
    }

    /**
     * Rejects an enveloped signature with a signature or reference digest algorithm that is not allowed, e.g. SHA-1
     */
    private static void validateSignatureAlgorithms(Signature signature) throws SignatureException {
        SignedInfo signedInfo = getSignedInfo(signature);
        try {
            for (int i = 0; i < signedInfo.getLength(); i++) {
                String digestAlgorithm = signedInfo.item(i).getMessageDigestAlgorithm().getAlgorithmURI();
                if (!ALLOWED_DIGEST_ALGORITHMS.contains(digestAlgorithm)) {
                    throw new SignatureException("Unsupported digest algorithm: " + digestAlgorithm);
                }
            }
        } catch (XMLSecurityException e) {
            throw new SignatureException("Invalid Reference in the signature", e);
        }
    }

    private static SignedInfo getSignedInfo(Signature signature) throws SignatureException {
        String signatureAlgorithm = signature.getSignatureAlgorithm();
        if (!ALLOWED_SIGNATURE_ALGORITHMS.contains(signatureAlgorithm)) {
            throw new SignatureException("Unsupported signature algorithm: " + signatureAlgorithm);
        }
        XMLSignature xmlSignature = signature instanceof SignatureImpl signatureImpl ? signatureImpl.getXMLSignature() : null;
        if (xmlSignature == null) {
            throw new SignatureException("Signature has no XMLSignature to validate the digest algorithm");
        }
        return xmlSignature.getSignedInfo();
    }

    private SAMLServiceProvider getSAMLServiceProvider(String entityId) {
        return this.serviceProviders
                .computeIfAbsent(entityId, key -> this.resolveSigningCredential(
                        this.configuration.getServiceProviders().stream()
                                .filter(samlServiceProvider -> samlServiceProvider.getEntityId().equals(entityId))
                                .findFirst()
                                .orElseThrow(() -> new IllegalArgumentException("Unknown SP entity: " + entityId))));
    }

    @SneakyThrows
    private XMLObject parseXMLObject(String xml, boolean encoded, boolean deflated) {
        if (encoded) {
            xml = EncodingUtils.samlDecode(xml, deflated);
        }
        Document document = this.parserPool.parse(new ByteArrayInputStream(xml.getBytes()));
        Element element = document.getDocumentElement();
        return getUnmarshallerFactory().getUnmarshaller(element).unmarshall(element);
    }

    @Override
    @SneakyThrows
    public AuthnRequest parseAuthnRequest(String xml, boolean encoded, boolean deflated) {
        AuthnRequest authnRequest = (AuthnRequest) parseXMLObject(xml, encoded, deflated);
        SAMLServiceProvider serviceProvider = this.serviceProviderOf(authnRequest);
        this.validateSignature(authnRequest, serviceProvider.getCredentials(), this.configuration.isRequiresSignedAuthnRequest());
        return authnRequest;
    }

    @Override
    @SneakyThrows
    public AuthnRequest parseAuthnRequestRedirectBinding(String rawQueryString) {
        Map<String, String> rawParameters = rawRedirectParameters(rawQueryString);
        String rawSamlRequest = rawParameters.get(SAML_REQUEST);
        if (StringUtils.isEmpty(rawSamlRequest)) {
            throw new IllegalArgumentException("Missing SAMLRequest parameter");
        }
        AuthnRequest authnRequest = (AuthnRequest) parseXMLObject(urlDecode(rawSamlRequest), true, true);
        SAMLServiceProvider serviceProvider = this.serviceProviderOf(authnRequest);

        String rawSignature = rawParameters.get(SIGNATURE);
        if (rawSignature == null) {
            //No detached signature: an enveloped XML signature - not according to the binding, but harmless - or none
            this.validateSignature(authnRequest, serviceProvider.getCredentials(), this.configuration.isRequiresSignedAuthnRequest());
            return authnRequest;
        }
        String rawSigAlg = rawParameters.get(SIG_ALG);
        if (StringUtils.isEmpty(rawSigAlg)) {
            throw new SignatureException("Missing SigAlg parameter for the Signature parameter");
        }
        String sigAlg = urlDecode(rawSigAlg);
        if (!ALLOWED_SIGNATURE_ALGORITHMS.contains(sigAlg)) {
            throw new SignatureException("Unsupported SigAlg: " + sigAlg);
        }
        //SAML bindings 3.4.4.1: the signed octets are the parameters in this order, with their values as received
        StringBuilder signedContent = new StringBuilder(SAML_REQUEST).append("=").append(rawSamlRequest);
        if (rawParameters.containsKey(RELAY_STATE)) {
            signedContent.append("&").append(RELAY_STATE).append("=").append(rawParameters.get(RELAY_STATE));
        }
        signedContent.append("&").append(SIG_ALG).append("=").append(rawSigAlg);

        byte[] signature = Base64.getMimeDecoder().decode(urlDecode(rawSignature));
        byte[] input = signedContent.toString().getBytes(UTF_8);
        boolean valid = signature.length > 0 && serviceProvider.getCredentials().stream()
                .anyMatch(credential -> verifyRedirectSignature(credential, sigAlg, signature, input));
        if (!valid) {
            throw new SignatureException("Invalid signature of the HTTP-Redirect AuthnRequest from " +
                    serviceProvider.getEntityId());
        }
        return authnRequest;
    }

    private static boolean verifyRedirectSignature(Credential credential, String sigAlg, byte[] signature, byte[] input) {
        try {
            return XMLSigningUtil.verifyWithURI(credential, sigAlg, signature, input);
        } catch (org.opensaml.security.SecurityException | RuntimeException e) {
            LOG.debug("Signature verification of the HTTP-Redirect AuthnRequest failed", e);
            return false;
        }
    }

    /**
     * The SAML parameters of the query string with their values as received - not URL-decoded - as the signature
     * is calculated over the values as sent. The names are decoded, and duplicates are rejected: the servlet API
     * returns the first value of a parameter, so a duplicate could make the verified value differ from the used value.
     */
    private static Map<String, String> rawRedirectParameters(String rawQueryString) {
        if (StringUtils.isEmpty(rawQueryString)) {
            throw new IllegalArgumentException("Missing query string");
        }
        Map<String, String> rawParameters = new HashMap<>();
        for (String pair : rawQueryString.split("&")) {
            if (pair.isEmpty()) {
                continue;
            }
            int index = pair.indexOf('=');
            String name = urlDecode(index < 0 ? pair : pair.substring(0, index));
            String rawValue = index < 0 ? "" : pair.substring(index + 1);
            if (REDIRECT_PARAMETERS.contains(name) && rawParameters.putIfAbsent(name, rawValue) != null) {
                throw new IllegalArgumentException("Duplicate parameter: " + name);
            }
        }
        return rawParameters;
    }

    private static String urlDecode(String value) {
        return URLDecoder.decode(value, UTF_8);
    }

    private SAMLServiceProvider serviceProviderOf(AuthnRequest authnRequest) {
        Issuer issuer = authnRequest.getIssuer();
        if (issuer == null || StringUtils.isEmpty(issuer.getValue())) {
            throw new IllegalArgumentException("Missing Issuer in AuthnRequest");
        }
        SAMLServiceProvider serviceProvider = this.getSAMLServiceProvider(issuer.getValue());
        if (serviceProvider == null) {
            throw new IllegalArgumentException("Metadata of SP entity not available: " + issuer.getValue());
        }
        if (!serviceProvider.getAcsLocation().equalsIgnoreCase(authnRequest.getAssertionConsumerServiceURL())) {
            throw new IllegalArgumentException(String.format("ACS locations (%s, %s) does not match", serviceProvider.getAcsLocation(),
                    authnRequest.getAssertionConsumerServiceURL()));
        }
        return serviceProvider;
    }

    @SneakyThrows
    @Override
    public String createAuthnRequest(SAMLServiceProvider serviceProvider,
                                     String destination,
                                     boolean signRequest,
                                     boolean forceAuthn,
                                     String authnContextClassRef) {
        AuthnRequest authnRequest = buildSAMLObject(AuthnRequest.class);
        authnRequest.setAssertionConsumerServiceURL(serviceProvider.getAcsLocation());
        authnRequest.setDestination(destination);
        authnRequest.setForceAuthn(forceAuthn);
        authnRequest.setID("A" + UUID.randomUUID());
        authnRequest.setIsPassive(false);
        authnRequest.setIssueInstant(Instant.now());
        authnRequest.setProtocolBinding(SAMLConstants.SAML2_POST_BINDING_URI);
        authnRequest.setVersion(SAMLVersion.VERSION_20);

        Issuer issuer = buildSAMLObject(Issuer.class);
        issuer.setValue(serviceProvider.getEntityId());
        authnRequest.setIssuer(issuer);

        if (StringUtils.isNotEmpty(authnContextClassRef)) {
            RequestedAuthnContext requestedAuthnContext = buildSAMLObject(RequestedAuthnContext.class);
            AuthnContextClassRef newAuthnContextClassRef = buildSAMLObject(AuthnContextClassRef.class);
            newAuthnContextClassRef.setURI(authnContextClassRef);
            requestedAuthnContext.getAuthnContextClassRefs().add(newAuthnContextClassRef);
            authnRequest.setRequestedAuthnContext(requestedAuthnContext);
        }

        if (signRequest) {
            this.signObject(authnRequest, serviceProvider.getCredential());
        }

        Element element = XMLObjectSupport.marshall(authnRequest);
        String samlAuthnRequest = SerializeSupport.nodeToString(element);
        return deflatedBase64encoded(samlAuthnRequest);
    }

    @Override
    @SneakyThrows
    public Response parseResponse(String xml) {
        Response response = (Response) parseXMLObject(xml, true, false);
        this.validateSignature(response, this.signingCredential, this.configuration.isRequiresSignedResponse());
        return response;
    }

    private KeyInfoGenerator getKeyInfoGenerator(Credential credential) {
        NamedKeyInfoGeneratorManager manager = DefaultSecurityConfigurationBootstrap
                .buildBasicKeyInfoGeneratorManager();
        return manager.getDefaultManager().getFactory(credential).newInstance();
    }

    @SneakyThrows
    protected void signObject(SignableSAMLObject signable,
                              Credential credential) {
        Signature signature = buildSAMLObject(Signature.class);
        signable.setSignature(signature);

        SignatureSigningParameters signingParameters = new SignatureSigningParameters();
        signingParameters.setSigningCredential(credential);
        signingParameters.setKeyInfoGenerator(getKeyInfoGenerator(credential));
        signingParameters.setSignatureAlgorithm(SignatureConstants.ALGO_ID_SIGNATURE_RSA_SHA512);
        signingParameters.setSignatureCanonicalizationAlgorithm(SignatureConstants.ALGO_ID_C14N_EXCL_OMIT_COMMENTS);
        signingParameters.setSignatureReferenceDigestMethod(SignatureConstants.ALGO_ID_DIGEST_SHA512);

        SignatureSupport.prepareSignatureParams(signature, signingParameters);
        Marshaller marshaller = XMLObjectProviderRegistrySupport.getMarshallerFactory().getMarshaller(signable);
        marshaller.marshall(signable);
        Signer.signObject(signature);
    }

    @SneakyThrows
    @SuppressWarnings("unchecked")
    private <T extends XMLObject> T buildSAMLObject(final Class<T> clazz) {
        QName defaultElementName = (QName) clazz.getDeclaredField("DEFAULT_ELEMENT_NAME").get(null);
        return (T) XMLObjectProviderRegistrySupport.getBuilderFactory().getBuilder(defaultElementName).buildObject(defaultElementName);
    }

    @SneakyThrows
    @Override
    public void sendResponse(String spEntityID,
                             String inResponseTo,
                             String nameId,
                             SAMLStatus status,
                             String relayState,
                             String optionalMessage,
                             String authnContextClassRefValue,
                             List<SAMLAttribute> samlAttributes,
                             HttpServletResponse servletResponse) {
        SAMLServiceProvider serviceProvider = this.getSAMLServiceProvider(spEntityID);

        Instant now = Instant.now();
        Instant notOnOrAfter = now.plus(skewTime);
        Instant notBefore = now.minus(skewTime);
        //Very cumbersome Open-SAML interface, can't be helped
        Response response = buildSAMLObject(Response.class);
        String acsLocation = serviceProvider.getAcsLocation();
        response.setDestination(acsLocation);
        response.setID("RP" + UUID.randomUUID());
        response.setInResponseTo(inResponseTo);
        response.setIssueInstant(now);

        Issuer issuer = buildSAMLObject(Issuer.class);
        String idpEntityID = this.configuration.getIdentityProvider().getEntityId();
        issuer.setValue(idpEntityID);
        issuer.setFormat(NameIDType.ENTITY);
        response.setIssuer(issuer);
        response.setVersion(SAMLVersion.VERSION_20);

        org.opensaml.saml.saml2.core.Status newStatus = buildSAMLObject(org.opensaml.saml.saml2.core.Status.class);
        StatusCode statusCode = buildSAMLObject(StatusCode.class);
        if (status.equals(SAMLStatus.NO_AUTHN_CONTEXT)) {
            statusCode.setValue(StatusCode.RESPONDER);
            StatusCode innerStatusCode = buildSAMLObject(StatusCode.class);
            innerStatusCode.setValue(SAMLStatus.NO_AUTHN_CONTEXT.getStatus());
            statusCode.setStatusCode(innerStatusCode);
        } else {
            statusCode.setValue(status.getStatus());
        }
        newStatus.setStatusCode(statusCode);
        if (StringUtils.isNotEmpty(optionalMessage)) {
            StatusMessage statusMessage = buildSAMLObject(StatusMessage.class);
            statusMessage.setValue(optionalMessage);
            newStatus.setStatusMessage(statusMessage);

            StatusDetail statusDetail = buildSAMLObject(StatusDetail.class);
            XSStringBuilder stringBuilder = (XSStringBuilder) XMLObjectProviderRegistrySupport.getBuilderFactory().getBuilder(XSString.TYPE_NAME);
            XSString stringValue = stringBuilder.buildObject(AttributeValue.DEFAULT_ELEMENT_NAME, XSString.TYPE_NAME);
            stringValue.setValue(optionalMessage);
            statusDetail.getUnknownXMLObjects().add(stringValue);
            newStatus.setStatusDetail(statusDetail);
        }
        response.setStatus(newStatus);

        if (status.equals(SAMLStatus.SUCCESS)) {
            Assertion assertion = buildSAMLObject(Assertion.class);
            // Can't re-use, because it is already the child of another XML Object
            Issuer newIssuer = buildSAMLObject(Issuer.class);
            newIssuer.setValue(idpEntityID);
            newIssuer.setFormat(NameIDType.ENTITY);
            assertion.setIssuer(newIssuer);
            assertion.setID("A" + UUID.randomUUID());
            assertion.setIssueInstant(now);
            assertion.setVersion(SAMLVersion.VERSION_20);

            Subject subject = buildSAMLObject(Subject.class);
            NameID nameID = buildSAMLObject(NameID.class);
            nameID.setValue(nameId);
            nameID.setFormat(NameIDType.PERSISTENT);
            subject.setNameID(nameID);

            SubjectConfirmation subjectConfirmation = buildSAMLObject(SubjectConfirmation.class);
            subjectConfirmation.setMethod(SubjectConfirmation.METHOD_BEARER);
            SubjectConfirmationData subjectConfirmationData = buildSAMLObject(SubjectConfirmationData.class);
            subjectConfirmationData.setInResponseTo(inResponseTo);
            subjectConfirmationData.setNotOnOrAfter(notOnOrAfter);
            subjectConfirmationData.setNotBefore(notBefore);
            subjectConfirmationData.setRecipient(acsLocation);
            subjectConfirmation.setSubjectConfirmationData(subjectConfirmationData);
            subject.getSubjectConfirmations().add(subjectConfirmation);
            assertion.setSubject(subject);

            Conditions conditions = buildSAMLObject(Conditions.class);
            conditions.setNotBefore(notBefore);
            conditions.setNotOnOrAfter(notOnOrAfter);
            AudienceRestriction audienceRestriction = buildSAMLObject(AudienceRestriction.class);
            Audience audience = buildSAMLObject(Audience.class);
            audience.setURI(spEntityID);
            audienceRestriction.getAudiences().add(audience);
            conditions.getAudienceRestrictions().add(audienceRestriction);
            assertion.setConditions(conditions);

            AuthnStatement authnStatement = buildSAMLObject(AuthnStatement.class);
            authnStatement.setAuthnInstant(now);
            authnStatement.setSessionIndex("IDX" + UUID.randomUUID());
            authnStatement.setSessionNotOnOrAfter(notOnOrAfter);

            AuthnContext authnContext = buildSAMLObject(AuthnContext.class);
            AuthnContextClassRef authnContextClassRef = buildSAMLObject(AuthnContextClassRef.class);
            authnContextClassRef.setURI(authnContextClassRefValue);
            authnContext.setAuthnContextClassRef(authnContextClassRef);

            AuthenticatingAuthority authenticatingAuthority = buildSAMLObject(AuthenticatingAuthority.class);
            authenticatingAuthority.setURI(idpEntityID);
            authnContext.getAuthenticatingAuthorities().add(authenticatingAuthority);
            authnStatement.setAuthnContext(authnContext);
            assertion.getAuthnStatements().add(authnStatement);

            AttributeStatement attributeStatement = buildSAMLObject(AttributeStatement.class);
            List<Attribute> attributes = attributeStatement.getAttributes();
            Map<String, List<SAMLAttribute>> groupedSAMLAttributes = samlAttributes.stream().collect(Collectors.groupingBy(SAMLAttribute::getName));
            XSStringBuilder stringBuilder = (XSStringBuilder) XMLObjectProviderRegistrySupport.getBuilderFactory().getBuilder(XSString.TYPE_NAME);

            groupedSAMLAttributes.forEach((name, values) -> {
                Attribute attribute = buildSAMLObject(Attribute.class);
                attribute.setName(name);
                attribute.setNameFormat(Attribute.URI_REFERENCE);
                attribute.getAttributeValues().addAll(values.stream().map(value -> {
                    XSString stringValue = stringBuilder.buildObject(AttributeValue.DEFAULT_ELEMENT_NAME, XSString.TYPE_NAME);
                    stringValue.setValue(value.getValue());
                    return stringValue;
                }).toList());
                attributes.add(attribute);
            });
            assertion.getAttributeStatements().add(attributeStatement);

            this.signObject(assertion, this.signingCredential);
            response.getAssertions().add(assertion);
        }

        this.signObject(response, this.signingCredential);

        Element element = XMLObjectSupport.marshall(response);
        String samlResponse = SerializeSupport.nodeToString(element);

        Map<String, Object> model = new HashMap<>();
        model.put("action", acsLocation);
        String encoded = EncodingUtils.samlEncode(samlResponse);
        model.put("SAMLResponse", encoded);
        if (StringUtils.isNotEmpty(relayState)) {
            model.put("RelayState", EncodingUtils.toISO8859_1(StringEscapeUtils.escapeHtml4(relayState)));
        }

        servletResponse.setContentType("text/html");
        servletResponse.setCharacterEncoding(UTF_8.name());

        servletResponse.setHeader("Cache-Control", "no-cache, no-store, max-age=0, must-revalidate");
        servletResponse.setHeader("Pragma", "no-cache");
        servletResponse.setHeader("Expires", "0");

        StringWriter out = new StringWriter();
        velocityEngine.process(model, out);
        servletResponse.getWriter().write(out.toString());
    }

    @SneakyThrows
    @Override
    public String metaData(String singleSignOnServiceURI, String name, String description, String logoURI) {
        EntityDescriptor entityDescriptor = buildSAMLObject(EntityDescriptor.class);
        entityDescriptor.setEntityID(this.configuration.getIdentityProvider().getEntityId());
        entityDescriptor.setID("M" + UUID.randomUUID());
        entityDescriptor.setValidUntil(Instant.now().plus(2 * 365, ChronoUnit.DAYS));

        IDPSSODescriptor idpssoDescriptor = buildSAMLObject(IDPSSODescriptor.class);

        Extensions extensions = buildSAMLObject(Extensions.class);
        UIInfo uiInfo = buildSAMLObject(UIInfo.class);
        List.of("en", "nl").forEach(lang -> {
                    Description newDescription = buildSAMLObject(Description.class);
                    newDescription.setValue(description);
                    newDescription.setXMLLang(lang);
                    uiInfo.getDescriptions().add(newDescription);

                    DisplayName newDisplayName = buildSAMLObject(DisplayName.class);
                    newDisplayName.setValue(description);
                    newDisplayName.setXMLLang(lang);
                    uiInfo.getDisplayNames().add(newDisplayName);
                }
        );

        Logo logo = buildSAMLObject(Logo.class);
        logo.setHeight(160);
        logo.setWidth(200);
        logo.setURI(logoURI);
        uiInfo.getLogos().add(logo);

        extensions.getUnknownXMLObjects().add(uiInfo);
        idpssoDescriptor.setExtensions(extensions);

        NameIDFormat nameIDFormat = buildSAMLObject(NameIDFormat.class);
        nameIDFormat.setURI(NameIDType.PERSISTENT);
        idpssoDescriptor.getNameIDFormats().add(nameIDFormat);

        idpssoDescriptor.addSupportedProtocol(SAML20P_NS);

        SingleSignOnService singleSignOnService = buildSAMLObject(SingleSignOnService.class);
        singleSignOnService.setLocation(singleSignOnServiceURI);
        singleSignOnService.setBinding(SAML2_POST_BINDING_URI);

        idpssoDescriptor.getSingleSignOnServices().add(singleSignOnService);

        X509KeyInfoGeneratorFactory keyInfoGeneratorFactory = new X509KeyInfoGeneratorFactory();
        keyInfoGeneratorFactory.setEmitEntityCertificate(true);
        KeyInfoGenerator keyInfoGenerator = keyInfoGeneratorFactory.newInstance();

        KeyDescriptor encKeyDescriptor = buildSAMLObject(KeyDescriptor.class);
        encKeyDescriptor.setUse(UsageType.SIGNING);

        encKeyDescriptor.setKeyInfo(keyInfoGenerator.generate(this.signingCredential));

        idpssoDescriptor.getKeyDescriptors().add(encKeyDescriptor);

        entityDescriptor.getRoleDescriptors().add(idpssoDescriptor);

        Organization organization = buildSAMLObject(Organization.class);
        List.of("en", "nl").forEach(lang -> {
            OrganizationName organizationName = buildSAMLObject(OrganizationName.class);
            organizationName.setValue(name);
            organizationName.setXMLLang(lang);
            organization.getOrganizationNames().add(organizationName);

            OrganizationDisplayName organizationDisplayName = buildSAMLObject(OrganizationDisplayName.class);
            organizationDisplayName.setValue(name);
            organizationDisplayName.setXMLLang(lang);
            organization.getDisplayNames().add(organizationDisplayName);

            OrganizationURL organizationURL = buildSAMLObject(OrganizationURL.class);
            organizationURL.setURI("https://www.surf.nl/" + (lang.equals("en") ? "en" : ""));
            organizationURL.setXMLLang(lang);
            organization.getURLs().add(organizationURL);
        });
        entityDescriptor.setOrganization(organization);

        this.signObject(entityDescriptor, this.signingCredential);

        Element element = XMLObjectSupport.marshall(entityDescriptor);
        return SerializeSupport.nodeToString(element);
    }

    @SneakyThrows
    private static Credential credential(String base64Certificate) {
        byte[] certBytes = X509Utilities.getDER(base64Certificate);
        java.security.cert.X509Certificate certificate = X509Utilities.getCertificate(certBytes);
        return new BasicX509Credential(certificate);
    }

    @SneakyThrows
    @Override
    public SAMLServiceProvider resolveSigningCredential(SAMLServiceProvider serviceProvider) {
        try {
            String xml = IOUtils.toString(URI.create(serviceProvider.getMetaDataUrl()).toURL(), Charset.defaultCharset());
            EntityDescriptor entityDescriptor = (EntityDescriptor) this.parseXMLObject(xml, false, false);
            String acsLocation = entityDescriptor.getSPSSODescriptor(SAML20P_NS).getAssertionConsumerServices().get(0).getLocation();
            serviceProvider.setAcsLocation(acsLocation);

            //All signing certificates, e.g. the current and the new one during a key rollover. A KeyDescriptor
            //without a use is for both signing and encryption
            List<Credential> signingCredentials = entityDescriptor.getSPSSODescriptor(SAML20P_NS)
                    .getKeyDescriptors().stream()
                    .filter(kd -> kd.getUse() == null || kd.getUse() == UsageType.SIGNING || kd.getUse() == UsageType.UNSPECIFIED)
                    .filter(kd -> kd.getKeyInfo() != null)
                    .flatMap(kd -> kd.getKeyInfo().getX509Datas().stream())
                    .flatMap(x509Data -> x509Data.getX509Certificates().stream())
                    .map(X509Certificate::getValue)
                    .filter(StringUtils::isNotBlank)
                    .map(DefaultSAMLService::credential)
                    .toList();
            if (signingCredentials.isEmpty()) {
                throw new IllegalArgumentException("No signing certificate in the metadata of " + serviceProvider.getEntityId());
            }
            serviceProvider.setCredentials(signingCredentials);

            return serviceProvider;
        } catch (RuntimeException | IOException e) {
            LOG.error("Error in resolving MetaData for metaData URL:{}", serviceProvider.getMetaDataUrl(), e);
            return null;
        }
    }

    @SneakyThrows
    @Override
    public String serviceProviderMetaData(SAMLServiceProvider serviceProvider) {
        EntityDescriptor entityDescriptor = buildSAMLObject(EntityDescriptor.class);
        entityDescriptor.setEntityID(serviceProvider.getEntityId());
        entityDescriptor.setID("M" + UUID.randomUUID());
        entityDescriptor.setValidUntil(Instant.now().plus(10 * 365, ChronoUnit.DAYS));

        SPSSODescriptor spssoDescriptor = buildSAMLObject(SPSSODescriptor.class);

        NameIDFormat nameIDFormat = buildSAMLObject(NameIDFormat.class);
        nameIDFormat.setURI(NameIDType.PERSISTENT);
        spssoDescriptor.getNameIDFormats().add(nameIDFormat);

        spssoDescriptor.addSupportedProtocol(SAML20P_NS);

        AssertionConsumerService assertionConsumerService = buildSAMLObject(AssertionConsumerService.class);
        assertionConsumerService.setLocation(serviceProvider.getAcsLocation());
        assertionConsumerService.setBinding(SAML2_POST_BINDING_URI);

        spssoDescriptor.getAssertionConsumerServices().add(assertionConsumerService);

        X509KeyInfoGeneratorFactory keyInfoGeneratorFactory = new X509KeyInfoGeneratorFactory();
        keyInfoGeneratorFactory.setEmitEntityCertificate(true);
        KeyInfoGenerator keyInfoGenerator = keyInfoGeneratorFactory.newInstance();

        KeyDescriptor encKeyDescriptor = buildSAMLObject(KeyDescriptor.class);
        encKeyDescriptor.setUse(UsageType.SIGNING);

        encKeyDescriptor.setKeyInfo(keyInfoGenerator.generate(serviceProvider.getCredential()));

        spssoDescriptor.getKeyDescriptors().add(encKeyDescriptor);

        entityDescriptor.getRoleDescriptors().add(spssoDescriptor);
        this.signObject(entityDescriptor, serviceProvider.getCredential());

        Element element = XMLObjectSupport.marshall(entityDescriptor);
        return SerializeSupport.nodeToString(element);
    }

}
