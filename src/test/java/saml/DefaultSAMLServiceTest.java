package saml;

import lombok.SneakyThrows;
import net.shibboleth.shared.resolver.CriteriaSet;
import net.shibboleth.shared.resolver.ResolverException;
import net.shibboleth.shared.xml.SerializeSupport;
import org.apache.commons.io.IOUtils;
import org.jsoup.Jsoup;
import org.jsoup.nodes.Document;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;
import org.opensaml.core.criterion.EntityIdCriterion;
import org.opensaml.core.xml.schema.XSString;
import org.opensaml.core.xml.util.XMLObjectSupport;
import org.opensaml.saml.saml2.core.Assertion;
import org.opensaml.saml.saml2.core.AuthnRequest;
import org.opensaml.saml.saml2.core.Response;
import org.opensaml.saml.saml2.core.StatusCode;
import org.opensaml.security.credential.Credential;
import org.opensaml.security.credential.UsageType;
import org.opensaml.security.credential.impl.KeyStoreCredentialResolver;
import org.opensaml.security.criteria.UsageCriterion;
import org.opensaml.xmlsec.SignatureSigningParameters;
import org.opensaml.xmlsec.config.impl.DefaultSecurityConfigurationBootstrap;
import org.opensaml.xmlsec.crypto.XMLSigningUtil;
import org.opensaml.xmlsec.signature.Signature;
import org.opensaml.xmlsec.signature.support.SignatureConstants;
import org.opensaml.xmlsec.signature.support.SignatureException;
import org.opensaml.xmlsec.signature.support.SignatureSupport;
import org.opensaml.xmlsec.signature.support.Signer;
import org.springframework.mock.web.MockHttpServletResponse;
import org.w3c.dom.Element;
import saml.crypto.KeyStoreLocator;
import saml.model.*;

import java.io.File;
import java.io.InputStream;
import java.net.URLEncoder;
import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;
import java.security.KeyStore;
import java.text.SimpleDateFormat;
import java.time.Instant;
import java.util.*;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Collectors;
import java.util.stream.Stream;

import static com.github.tomakehurst.wiremock.client.WireMock.*;
import static org.junit.jupiter.api.Assertions.*;
import static saml.parser.EncodingUtils.deflatedBase64encoded;

class DefaultSAMLServiceTest {

    private static final SimpleDateFormat issueFormat = new SimpleDateFormat("yyyy-MM-dd'T'HH:mm:ss");
    private static final String spEntityId = "https://engine.test.surfconext.nl/authentication/sp/metadata";
    private static final Credential signingCredential;
    //A key that is not in the metadata of the SP
    private static final Credential otherCredential;
    private static final String relayState = "https://sp.example.org/landing?a=1&b=two words";
    private static final Pattern KEY_DESCRIPTOR = Pattern.compile("(?s)<(\\w+:)?KeyDescriptor\\b.*?</(\\w+:)?KeyDescriptor>");
    private static final Pattern PERCENT_ENCODED = Pattern.compile("%[0-9A-F]{2}");

    @RegisterExtension
    WireMockExtension mockServer = new WireMockExtension(8999);
    private DefaultSAMLService defaultSAMLService;

    static {
        java.security.Security.addProvider(
                new org.bouncycastle.jce.provider.BouncyCastleProvider()
        );
        signingCredential = credential(spEntityId, "saml_sp.crt", "saml_sp.pem");
        otherCredential = credential("https://other", "saml_idp.crt", "saml_idp.pem");
    }

    private static Credential credential(String entityId, String certificate, String privateKey) {
        KeyStore keyStore = KeyStoreLocator.createKeyStore(
                entityId,
                readFile(certificate),
                readFile(privateKey),
                "secret"
        );
        KeyStoreCredentialResolver resolver = new KeyStoreCredentialResolver(keyStore, Map.of(entityId, "secret"), UsageType.SIGNING);
        try {
            return resolver.resolveSingle(new CriteriaSet(new EntityIdCriterion(entityId), new UsageCriterion(UsageType.SIGNING)));
        } catch (ResolverException e) {
            throw new RuntimeException(e);
        }
    }

    @BeforeEach
    void beforeEach() {
        SAMLConfiguration samlConfiguration = getSamlConfiguration(false);
        defaultSAMLService = new DefaultSAMLService(samlConfiguration);
    }

    private String getSPMetaData() {
        return getSPMetaData(signingCredential);
    }

    private String getSPMetaData(Credential credential) {
        SAMLConfiguration samlConfiguration = new SAMLConfiguration(
                new SAMLIdentityProvider(
                        readFile("saml_idp.crt"),
                        readFile("saml_idp.pem"),
                        spEntityId),
                List.of(),
                false
        );
        SAMLServiceProvider serviceProvider = new SAMLServiceProvider(spEntityId, spEntityId);
        serviceProvider.setCredential(credential);
        serviceProvider.setAcsLocation("https://engine.test.surfconext.nl/authentication/sp/consume-assertion");
        DefaultSAMLService tempSamlIdPService = new DefaultSAMLService(samlConfiguration);
        return tempSamlIdPService.serviceProviderMetaData(serviceProvider);
    }

    private SAMLConfiguration getSamlConfiguration(boolean requiresSignedAuthnRequest) {
        return getSamlConfiguration(requiresSignedAuthnRequest, getSPMetaData());
    }

    private SAMLConfiguration getSamlConfiguration(boolean requiresSignedAuthnRequest, String metaData) {
        stubFor(get(urlPathMatching("/sp-metadata.xml")).willReturn(aResponse()
                .withHeader("Content-Type", "text/xml")
                .withBody(metaData)));
        SAMLServiceProvider serviceProvider = new SAMLServiceProvider(
                spEntityId,
                "http://localhost:8999/sp-metadata.xml"
        );
        SAMLConfiguration samlConfiguration = new SAMLConfiguration(
                new SAMLIdentityProvider(
                        readFile("saml_idp.crt"),
                        readFile("saml_idp.pem"),
                        spEntityId),
                List.of(serviceProvider),
                requiresSignedAuthnRequest,
                true
        );
        return samlConfiguration;
    }

    @SneakyThrows
    private String samlAuthnRequest() {
        return samlAuthnRequest("https://test.surfconext.nl");
    }

    @SneakyThrows
    private String samlAuthnRequest(String requesterId) {
        String samlRequestTemplate = readFile("authn_request.xml");
        String samlRequest = String.format(samlRequestTemplate, UUID.randomUUID(), issueFormat.format(new Date()), spEntityId)
                .replace("https://test.surfconext.nl", requesterId);
        return deflatedBase64encoded(samlRequest);
    }

    private static String urlEncode(String value) {
        return URLEncoder.encode(value, StandardCharsets.UTF_8);
    }

    /**
     * The HTTP-Redirect binding query string, signed as a SAML SP does: over the URL-encoded parameters
     */
    private static String redirectQueryString(String samlRequest, String relayState, String sigAlg, Credential credential) {
        return signed(unsignedQueryString(samlRequest, relayState, sigAlg), sigAlg, credential);
    }

    private static String unsignedQueryString(String samlRequest, String relayState, String sigAlg) {
        StringBuilder query = new StringBuilder("SAMLRequest=").append(urlEncode(samlRequest));
        if (relayState != null) {
            query.append("&RelayState=").append(urlEncode(relayState));
        }
        if (sigAlg != null) {
            query.append("&SigAlg=").append(urlEncode(sigAlg));
        }
        return query.toString();
    }

    @SneakyThrows
    private static String signed(String signedContent, String sigAlg, Credential credential) {
        byte[] signature = XMLSigningUtil.signWithURI(credential, sigAlg, signedContent.getBytes(StandardCharsets.UTF_8));
        return signedContent + "&Signature=" + urlEncode(Base64.getEncoder().encodeToString(signature));
    }

    private static String withoutParameter(String queryString, String name) {
        return Stream.of(queryString.split("&"))
                .filter(pair -> !pair.startsWith(name + "="))
                .collect(Collectors.joining("&"));
    }

    @SneakyThrows
    private String signedSamlAuthnRequest() {
        String samlRequest = samlAuthnRequest();

        AuthnRequest authnRequest = defaultSAMLService.parseAuthnRequest(samlRequest, true, true);
        defaultSAMLService.signObject(authnRequest, signingCredential);

        Element element = XMLObjectSupport.marshall(authnRequest);
        String xml = SerializeSupport.nodeToString(element);

        return deflatedBase64encoded(xml);
    }


    /**
     * An AuthnRequest with an enveloped signature, created with the given signature and reference digest algorithm
     */
    @SneakyThrows
    private String signedSamlAuthnRequest(String signatureAlgorithm, String digestAlgorithm) {
        AuthnRequest authnRequest = defaultSAMLService.parseAuthnRequest(samlAuthnRequest(), true, true);
        Signature signature = (Signature) XMLObjectSupport.buildXMLObject(Signature.DEFAULT_ELEMENT_NAME);
        authnRequest.setSignature(signature);

        SignatureSigningParameters signingParameters = new SignatureSigningParameters();
        signingParameters.setSigningCredential(signingCredential);
        signingParameters.setKeyInfoGenerator(DefaultSecurityConfigurationBootstrap.buildBasicKeyInfoGeneratorManager()
                .getDefaultManager().getFactory(signingCredential).newInstance());
        signingParameters.setSignatureAlgorithm(signatureAlgorithm);
        signingParameters.setSignatureCanonicalizationAlgorithm(SignatureConstants.ALGO_ID_C14N_EXCL_OMIT_COMMENTS);
        signingParameters.setSignatureReferenceDigestMethod(digestAlgorithm);
        SignatureSupport.prepareSignatureParams(signature, signingParameters);

        Element element = XMLObjectSupport.marshall(authnRequest);
        Signer.signObject(signature);
        return deflatedBase64encoded(SerializeSupport.nodeToString(element));
    }

    @SneakyThrows
    private static String readFile(String path) {
        InputStream inputStream = DefaultSAMLService.class.getClassLoader().getResourceAsStream(path);
        return IOUtils.toString(inputStream, Charset.defaultCharset());
    }

    @SneakyThrows
    @Test
    void parseAuthnRequest() {
        String samlRequest = this.samlAuthnRequest();
        AuthnRequest authnRequest = defaultSAMLService.parseAuthnRequest(samlRequest, true, true);
        String uri = authnRequest.getScoping().getRequesterIDs().get(0).getURI();
        assertEquals("https://test.surfconext.nl", uri);
    }

    @SneakyThrows
    @Test
    void parseAuthnRequestSignatureMissing() {
        SAMLConfiguration samlConfiguration = getSamlConfiguration(true);
        DefaultSAMLService idPService = new DefaultSAMLService(samlConfiguration);
        String samlRequest = this.samlAuthnRequest();

        assertThrows(SignatureException.class, () -> idPService.parseAuthnRequest(samlRequest, true, true));
    }

    @SneakyThrows
    @Test
    void unknownServiceProvider() {
        String samlRequestTemplate = readFile("authn_request.xml");
        String samlRequest = String.format(samlRequestTemplate, UUID.randomUUID(), issueFormat.format(new Date()), "https://nope.nl");
        String encodedSamlRequest = deflatedBase64encoded(samlRequest);
        assertThrows(IllegalArgumentException.class, () -> defaultSAMLService.parseAuthnRequest(encodedSamlRequest, true, true));
    }

    @SneakyThrows
    @Test
    void acsLocationInvalid() {
        String samlRequestTemplate = readFile("authn_request.xml");
        String samlRequest = String.format(samlRequestTemplate, UUID.randomUUID(), issueFormat.format(new Date()), spEntityId);
        samlRequest = samlRequest.replace("https://engine.test.surfconext.nl/authentication/sp/consume-assertion", "https://nope");
        String encodedSamlRequest = deflatedBase64encoded(samlRequest);
        assertThrows(IllegalArgumentException.class, () -> defaultSAMLService.parseAuthnRequest(encodedSamlRequest, true, true));
    }

    @SneakyThrows
    @Test
    void parseSignedAuthnRequest() {
        String authnRequestXML = this.signedSamlAuthnRequest();
        AuthnRequest authnRequest = defaultSAMLService.parseAuthnRequest(authnRequestXML, true, true);

        String uri = authnRequest.getScoping().getRequesterIDs().get(0).getURI();
        assertEquals("https://test.surfconext.nl", uri);
    }

    @SneakyThrows
    @Test
    void sendResponse() {
        String inResponseTo = UUID.randomUUID().toString();
        MockHttpServletResponse httpServletResponse = new MockHttpServletResponse();
        defaultSAMLService.sendResponse(
                spEntityId,
                inResponseTo,
                "urn:specified",
                SAMLStatus.SUCCESS,
                "relayState😀",
                null,
                DefaultSAMLService.authnContextClassRefPassword,
                List.of(
                        new SAMLAttribute("group", "riders"),
                        new SAMLAttribute("group", "gliders"),
                        new SAMLAttribute("single", "value")
                ),
                httpServletResponse
        );
        String html = httpServletResponse.getContentAsString();
        Document document = Jsoup.parse(html);
        String relayState = document.select("input[name=\"RelayState\"]").first().attr("value");
        assertEquals("relayState?�", relayState);

        String samlResponse = document.select("input[name=\"SAMLResponse\"]").first().attr("value");
        //Convenient way to make simple assertions
        Response response = defaultSAMLService.parseResponse(samlResponse);

        String statusCode = response.getStatus().getStatusCode().getValue();
        assertEquals(statusCode, "urn:oasis:names:tc:SAML:2.0:status:Success");

        List<String> group = response
                .getAssertions().get(0)
                .getAttributeStatements().get(0)
                .getAttributes()
                .stream()
                .filter(attribute -> attribute.getName().equals("group")).findAny().get()
                .getAttributeValues().stream()
                .map(xmlObject -> ((XSString) xmlObject).getValue())
                .sorted()
                .collect(Collectors.toList());

        assertEquals(List.of("gliders", "riders"), group);

        Instant notBefore = response.getAssertions().get(0).getConditions().getNotBefore();
        Instant notOnOrAfter = response.getAssertions().get(0).getConditions().getNotOnOrAfter();
        Instant now = Instant.now();

        assertTrue(notBefore.isBefore(now));
        assertTrue(notOnOrAfter.isAfter(now));
    }

    @SneakyThrows
    @Test
    void sendResponseNoAuthnContext() {
        String inResponseTo = UUID.randomUUID().toString();
        MockHttpServletResponse httpServletResponse = new MockHttpServletResponse();
        defaultSAMLService.sendResponse(
                spEntityId,
                inResponseTo,
                "urn:specified",
                SAMLStatus.NO_AUTHN_CONTEXT,
                null,
                "Not Ok",
                DefaultSAMLService.authnContextClassRefPassword,
                List.of(),
                httpServletResponse
        );
        String html = httpServletResponse.getContentAsString();
        Document document = Jsoup.parse(html);
        String samlResponse = document.select("input[name=\"SAMLResponse\"]").first().attr("value");
        //Convenient way to make simple assertions
        Response response = defaultSAMLService.parseResponse(samlResponse);

        StatusCode statusCode = response.getStatus().getStatusCode();
        StatusCode innerStatusCode = statusCode.getStatusCode();
        assertEquals("urn:oasis:names:tc:SAML:2.0:status:Responder", statusCode.getValue());
        assertEquals(SAMLStatus.NO_AUTHN_CONTEXT.getStatus(), innerStatusCode.getValue());

        assertEquals("Not Ok", response.getStatus().getStatusMessage().getValue());
        assertEquals("Not Ok", ((XSString) response.getStatus().getStatusDetail().getUnknownXMLObjects().get(0)).getValue());

        List<Assertion> assertions = response.getAssertions();
        assertTrue(assertions.isEmpty());
    }

    @Test
    void metadata() {
        String singleSignOnServiceURI = "https://single.sign.on";
        String metaData = defaultSAMLService.metaData(
                singleSignOnServiceURI,
                "Test",
                "Test description",
                "https://static.surfconext.nl/media/idp/eduid.png");
        assertTrue(metaData.contains(singleSignOnServiceURI));
    }

    @Test
    void resolveSigningCredential() {
        SAMLServiceProvider serviceProvider = defaultSAMLService.resolveSigningCredential(
                new SAMLServiceProvider(spEntityId, "https://metadata.test.surfconext.nl/sp-metadata.xml")
        );
        assertEquals("https://engine.test.surfconext.nl/authentication/sp/metadata", serviceProvider.getEntityId());
        assertNotNull(serviceProvider.getCredential());
    }

    @Test
    void resolveSigningCredentialResilience() {
        SAMLServiceProvider serviceProvider = defaultSAMLService.resolveSigningCredential(
                new SAMLServiceProvider(spEntityId, "https://nope")
        );
        assertNull(serviceProvider);
    }

    @Test
    void createAuthnRequest() {
        SAMLServiceProvider serviceProvider = new SAMLServiceProvider(spEntityId, spEntityId);
        serviceProvider.setCredential(signingCredential);
        serviceProvider.setAcsLocation("https://engine.test.surfconext.nl/authentication/sp/consume-assertion");

        String authnRequestXML = this.defaultSAMLService.createAuthnRequest(serviceProvider,
                "https://mujina-idp.test.surfconext.nl/SingleSignOnService",
                true, true, "https://refeds.org/profile/mfa");

        AuthnRequest authnRequest = this.defaultSAMLService.parseAuthnRequest(authnRequestXML, true, true);
        assertEquals(serviceProvider.getEntityId(), authnRequest.getIssuer().getValue());
        assertEquals(serviceProvider.getAcsLocation(), authnRequest.getAssertionConsumerServiceURL());
    }

    /**
     * Tests signature wrapping attacks in the authentication requests, with the following message modifications:
     * - Wrapped content with/without signature
     * - Wrapped content in Object / RequestedAuthnContext
     * - Processed content with equal/modified/missing ID
     * This leads to 12 different message combinations.
     * The destination in every message is modified to hackmanit.de.
     * If any of the message is successfully validated AND hackmanit.de is processed as a valid destination,
     * the test fails.
     * Note that all messages were generated statically so there is a need for an update once the keys/certs
     * are updated.
     */
    @Test
    void testSignatureWrappingAttacks() {
        Stream.of(Objects.requireNonNull(new File(Objects.requireNonNull(DefaultSAMLService.class.getClassLoader()
                        .getResource("req-wrapping")).getPath())
                        .listFiles()))
                .sorted(Comparator.comparing(File::getName))
                .forEach(file -> {
                    String authnRequestXML = readFile("req-wrapping/" + file.getName());
                    assertThrows(SignatureException.class, () ->
                            defaultSAMLService.parseAuthnRequest(authnRequestXML, false, false));
                });
    }

    /**
     * Tests for node splitting attacks with CDATA and comments.
     * If any of the message is successfully split the issuer text content, an error is thrown.
     * Note that all messages were generated statically so there is a need for an update once the keys/certs
     * are updated.
     */
    @Test
    void testNodeSplitting() {
        String authnRequestXML = readFile("node-splitting/comment.xml");
        AuthnRequest authnRequest = defaultSAMLService.parseAuthnRequest(authnRequestXML, false, false);
        assertEquals("https://engine.test.surfconext.nl/authentication/sp/metadata", authnRequest.getIssuer().getValue());

        authnRequestXML = readFile("node-splitting/cdata.xml");
        authnRequest = defaultSAMLService.parseAuthnRequest(authnRequestXML, false, false);
        assertEquals("https://engine.test.surfconext.nl/authentication/sp/metadata", authnRequest.getIssuer().getValue());
    }

    private DefaultSAMLService requiresSignedAuthnRequestService() {
        return new DefaultSAMLService(getSamlConfiguration(true));
    }

    private static String requesterId(AuthnRequest authnRequest) {
        return authnRequest.getScoping().getRequesterIDs().get(0).getURI();
    }

    @Test
    void redirectBindingSigned() {
        String queryString = redirectQueryString(samlAuthnRequest(), relayState,
                SignatureConstants.ALGO_ID_SIGNATURE_RSA_SHA256, signingCredential);

        AuthnRequest authnRequest = requiresSignedAuthnRequestService().parseAuthnRequestRedirectBinding(queryString);
        assertEquals("https://test.surfconext.nl", requesterId(authnRequest));
        assertEquals(spEntityId, authnRequest.getIssuer().getValue());
    }

    @Test
    void redirectBindingSignedWithoutRelayState() {
        String queryString = redirectQueryString(samlAuthnRequest(), null,
                SignatureConstants.ALGO_ID_SIGNATURE_RSA_SHA512, signingCredential);

        AuthnRequest authnRequest = requiresSignedAuthnRequestService().parseAuthnRequestRedirectBinding(queryString);
        assertEquals("https://test.surfconext.nl", requesterId(authnRequest));
    }

    @Test
    void redirectBindingSignedOverRawValues() {
        //The signature is over the values as sent, so lower case percent-encoding must verify as well
        String sigAlg = SignatureConstants.ALGO_ID_SIGNATURE_RSA_SHA256;
        String unsigned = unsignedQueryString(samlAuthnRequest(), relayState, sigAlg);
        String lowerCase = PERCENT_ENCODED.matcher(unsigned).replaceAll(match -> match.group().toLowerCase());
        assertNotEquals(unsigned, lowerCase);

        AuthnRequest authnRequest = requiresSignedAuthnRequestService()
                .parseAuthnRequestRedirectBinding(signed(lowerCase, sigAlg, signingCredential));
        assertEquals("https://test.surfconext.nl", requesterId(authnRequest));
    }

    @Test
    void redirectBindingSignedChangedRequesterId() {
        String samlRequest = samlAuthnRequest();
        String queryString = redirectQueryString(samlRequest, relayState,
                SignatureConstants.ALGO_ID_SIGNATURE_RSA_SHA256, signingCredential);
        //Replace the signed request with one for another service
        String tampered = queryString.replace(urlEncode(samlRequest), urlEncode(samlAuthnRequest("https://other.service")));
        assertNotEquals(queryString, tampered);

        DefaultSAMLService samlService = requiresSignedAuthnRequestService();
        assertThrows(SignatureException.class, () -> samlService.parseAuthnRequestRedirectBinding(tampered));
        //Also if signatures are not required: a signature that is present is always verified
        assertThrows(SignatureException.class, () -> defaultSAMLService.parseAuthnRequestRedirectBinding(tampered));
    }

    @Test
    void redirectBindingSignedChangedRelayState() {
        String queryString = redirectQueryString(samlAuthnRequest(), relayState,
                SignatureConstants.ALGO_ID_SIGNATURE_RSA_SHA256, signingCredential);
        String tampered = queryString.replace(urlEncode(relayState), urlEncode("https://evil.org"));
        assertNotEquals(queryString, tampered);

        DefaultSAMLService samlService = requiresSignedAuthnRequestService();
        assertThrows(SignatureException.class, () -> samlService.parseAuthnRequestRedirectBinding(tampered));
    }

    @Test
    void redirectBindingSignedByOtherKey() {
        String queryString = redirectQueryString(samlAuthnRequest(), relayState,
                SignatureConstants.ALGO_ID_SIGNATURE_RSA_SHA256, otherCredential);

        DefaultSAMLService samlService = requiresSignedAuthnRequestService();
        assertThrows(SignatureException.class, () -> samlService.parseAuthnRequestRedirectBinding(queryString));
    }

    @Test
    void redirectBindingSignatureWithoutSigAlg() {
        String queryString = redirectQueryString(samlAuthnRequest(), relayState,
                SignatureConstants.ALGO_ID_SIGNATURE_RSA_SHA256, signingCredential);
        String withoutSigAlg = withoutParameter(queryString, "SigAlg");

        DefaultSAMLService samlService = requiresSignedAuthnRequestService();
        assertThrows(SignatureException.class, () -> samlService.parseAuthnRequestRedirectBinding(withoutSigAlg));
    }

    @Test
    void redirectBindingEmptySignature() {
        String queryString = unsignedQueryString(samlAuthnRequest(), relayState,
                SignatureConstants.ALGO_ID_SIGNATURE_RSA_SHA256) + "&Signature=";

        DefaultSAMLService samlService = requiresSignedAuthnRequestService();
        assertThrows(SignatureException.class, () -> samlService.parseAuthnRequestRedirectBinding(queryString));
    }

    @Test
    void redirectBindingSha1NotAllowed() {
        String queryString = redirectQueryString(samlAuthnRequest(), relayState,
                SignatureConstants.ALGO_ID_SIGNATURE_RSA_SHA1, signingCredential);

        DefaultSAMLService samlService = requiresSignedAuthnRequestService();
        SignatureException exception = assertThrows(SignatureException.class,
                () -> samlService.parseAuthnRequestRedirectBinding(queryString));
        assertTrue(exception.getMessage().startsWith("Unsupported SigAlg"));
    }

    @Test
    void redirectBindingSigAlgChanged() {
        //The signature is created with RSA-SHA256, but claims RSA-SHA512
        String unsigned = unsignedQueryString(samlAuthnRequest(), relayState, SignatureConstants.ALGO_ID_SIGNATURE_RSA_SHA256);
        String queryString = signed(unsigned, SignatureConstants.ALGO_ID_SIGNATURE_RSA_SHA256, signingCredential)
                .replace(urlEncode(SignatureConstants.ALGO_ID_SIGNATURE_RSA_SHA256), urlEncode(SignatureConstants.ALGO_ID_SIGNATURE_RSA_SHA512));

        DefaultSAMLService samlService = requiresSignedAuthnRequestService();
        assertThrows(SignatureException.class, () -> samlService.parseAuthnRequestRedirectBinding(queryString));
    }

    @Test
    void redirectBindingDuplicateParameters() {
        String queryString = redirectQueryString(samlAuthnRequest(), relayState,
                SignatureConstants.ALGO_ID_SIGNATURE_RSA_SHA256, signingCredential);
        String otherRequest = urlEncode(samlAuthnRequest("https://other.service"));

        DefaultSAMLService samlService = requiresSignedAuthnRequestService();
        assertThrows(IllegalArgumentException.class, () -> samlService.parseAuthnRequestRedirectBinding(
                queryString + "&SAMLRequest=" + otherRequest));
        //The servlet API decodes the names of the parameters as well
        assertThrows(IllegalArgumentException.class, () -> samlService.parseAuthnRequestRedirectBinding(
                "SAML%52equest=" + otherRequest + "&" + queryString));
        assertThrows(IllegalArgumentException.class, () -> samlService.parseAuthnRequestRedirectBinding(
                queryString + "&RelayState=other"));
        assertThrows(IllegalArgumentException.class, () -> samlService.parseAuthnRequestRedirectBinding(
                queryString + "&Signature=other"));
    }

    @Test
    void redirectBindingOtherParametersIgnored() {
        String queryString = redirectQueryString(samlAuthnRequest(), relayState,
                SignatureConstants.ALGO_ID_SIGNATURE_RSA_SHA256, signingCredential);

        AuthnRequest authnRequest = requiresSignedAuthnRequestService()
                .parseAuthnRequestRedirectBinding("lang=nl&" + queryString + "&&extra");
        assertEquals("https://test.surfconext.nl", requesterId(authnRequest));
    }

    @Test
    void redirectBindingUnsigned() {
        String queryString = unsignedQueryString(samlAuthnRequest(), relayState, null);

        AuthnRequest authnRequest = defaultSAMLService.parseAuthnRequestRedirectBinding(queryString);
        assertEquals("https://test.surfconext.nl", requesterId(authnRequest));

        DefaultSAMLService samlService = requiresSignedAuthnRequestService();
        assertThrows(SignatureException.class, () -> samlService.parseAuthnRequestRedirectBinding(queryString));
    }

    @Test
    void redirectBindingSignatureRemoved() {
        //Removing the signature to change the request is only prevented if signed requests are required
        String queryString = redirectQueryString(samlAuthnRequest(), relayState,
                SignatureConstants.ALGO_ID_SIGNATURE_RSA_SHA256, signingCredential);
        String withoutSignature = withoutParameter(withoutParameter(queryString, "Signature"), "SigAlg");

        DefaultSAMLService samlService = requiresSignedAuthnRequestService();
        assertThrows(SignatureException.class, () -> samlService.parseAuthnRequestRedirectBinding(withoutSignature));
    }

    @Test
    void redirectBindingEnvelopedSignature() {
        String queryString = unsignedQueryString(this.signedSamlAuthnRequest(), relayState, null);

        AuthnRequest authnRequest = requiresSignedAuthnRequestService().parseAuthnRequestRedirectBinding(queryString);
        assertEquals("https://test.surfconext.nl", requesterId(authnRequest));
    }

    @Test
    void parseSignedAuthnRequestSha256() {
        String samlRequest = signedSamlAuthnRequest(SignatureConstants.ALGO_ID_SIGNATURE_RSA_SHA256,
                SignatureConstants.ALGO_ID_DIGEST_SHA256);

        AuthnRequest authnRequest = requiresSignedAuthnRequestService().parseAuthnRequest(samlRequest, true, true);
        assertEquals("https://test.surfconext.nl", requesterId(authnRequest));
    }

    @Test
    void parseSignedAuthnRequestSha1SignatureNotAllowed() {
        String samlRequest = signedSamlAuthnRequest(SignatureConstants.ALGO_ID_SIGNATURE_RSA_SHA1,
                SignatureConstants.ALGO_ID_DIGEST_SHA1);

        //Also rejected if signed requests are not required: a present signature must be valid
        SignatureException exception = assertThrows(SignatureException.class,
                () -> defaultSAMLService.parseAuthnRequest(samlRequest, true, true));
        assertTrue(exception.getMessage().startsWith("Unsupported signature algorithm"));
    }

    @Test
    void parseSignedAuthnRequestSha1DigestNotAllowed() {
        String samlRequest = signedSamlAuthnRequest(SignatureConstants.ALGO_ID_SIGNATURE_RSA_SHA256,
                SignatureConstants.ALGO_ID_DIGEST_SHA1);

        SignatureException exception = assertThrows(SignatureException.class,
                () -> requiresSignedAuthnRequestService().parseAuthnRequest(samlRequest, true, true));
        assertTrue(exception.getMessage().startsWith("Unsupported digest algorithm"));
    }

    @Test
    void redirectBindingEnvelopedSha1SignatureNotAllowed() {
        //Leaving out the Signature parameter must not bypass the SigAlg policy with an enveloped SHA-1 signature
        String queryString = unsignedQueryString(signedSamlAuthnRequest(SignatureConstants.ALGO_ID_SIGNATURE_RSA_SHA1,
                SignatureConstants.ALGO_ID_DIGEST_SHA1), relayState, null);

        DefaultSAMLService samlService = requiresSignedAuthnRequestService();
        SignatureException exception = assertThrows(SignatureException.class,
                () -> samlService.parseAuthnRequestRedirectBinding(queryString));
        assertTrue(exception.getMessage().startsWith("Unsupported signature algorithm"));
    }

    @Test
    void redirectBindingMalformed() {
        assertThrows(IllegalArgumentException.class, () -> defaultSAMLService.parseAuthnRequestRedirectBinding(null));
        assertThrows(IllegalArgumentException.class, () -> defaultSAMLService.parseAuthnRequestRedirectBinding(""));
        assertThrows(IllegalArgumentException.class, () -> defaultSAMLService.parseAuthnRequestRedirectBinding("RelayState=x"));
        assertThrows(IllegalArgumentException.class, () -> defaultSAMLService.parseAuthnRequestRedirectBinding("SAMLRequest="));
    }

    @Test
    void redirectBindingUnknownServiceProvider() {
        String samlRequestTemplate = readFile("authn_request.xml");
        String samlRequest = String.format(samlRequestTemplate, UUID.randomUUID(), issueFormat.format(new Date()), "https://nope.nl");
        String queryString = redirectQueryString(deflatedBase64encodedUnchecked(samlRequest), relayState,
                SignatureConstants.ALGO_ID_SIGNATURE_RSA_SHA256, signingCredential);

        assertThrows(IllegalArgumentException.class, () -> defaultSAMLService.parseAuthnRequestRedirectBinding(queryString));
    }

    @SneakyThrows
    private static String deflatedBase64encodedUnchecked(String xml) {
        return deflatedBase64encoded(xml);
    }

    /**
     * Metadata with two signing certificates, as during a key rollover: the first one is the other key
     */
    private String rolloverMetaData() {
        String metaData = getSPMetaData();
        Matcher current = KEY_DESCRIPTOR.matcher(metaData);
        Matcher other = KEY_DESCRIPTOR.matcher(getSPMetaData(otherCredential));
        assertTrue(current.find());
        assertTrue(other.find());
        return metaData.substring(0, current.start()) + other.group() + metaData.substring(current.start());
    }

    @Test
    void resolveSigningCredentialKeyRollover() {
        DefaultSAMLService samlService = new DefaultSAMLService(getSamlConfiguration(true, rolloverMetaData()));
        SAMLServiceProvider serviceProvider = samlService.resolveSigningCredential(
                new SAMLServiceProvider(spEntityId, "http://localhost:8999/sp-metadata.xml"));
        assertEquals(2, serviceProvider.getCredentials().size());
        assertEquals(serviceProvider.getCredentials().get(0), serviceProvider.getCredential());
    }

    @Test
    void redirectBindingKeyRollover() {
        DefaultSAMLService samlService = new DefaultSAMLService(getSamlConfiguration(true, rolloverMetaData()));
        //Signed with the second signing certificate in the metadata
        String queryString = redirectQueryString(samlAuthnRequest(), relayState,
                SignatureConstants.ALGO_ID_SIGNATURE_RSA_SHA256, signingCredential);
        assertEquals("https://test.surfconext.nl", requesterId(samlService.parseAuthnRequestRedirectBinding(queryString)));
        //And the enveloped signature as well
        assertEquals("https://test.surfconext.nl", requesterId(samlService.parseAuthnRequest(signedSamlAuthnRequest(), true, true)));
    }

    @Test
    void redirectBindingKeyDescriptorWithoutUse() {
        String metaData = getSPMetaData();
        String withoutUse = metaData.replaceAll("(<(\\w+:)?KeyDescriptor) use=\"signing\"", "$1");
        assertNotEquals(metaData, withoutUse);

        DefaultSAMLService samlService = new DefaultSAMLService(getSamlConfiguration(true, withoutUse));
        String queryString = redirectQueryString(samlAuthnRequest(), relayState,
                SignatureConstants.ALGO_ID_SIGNATURE_RSA_SHA256, signingCredential);
        assertEquals("https://test.surfconext.nl", requesterId(samlService.parseAuthnRequestRedirectBinding(queryString)));
    }

    @Test
    void resolveSigningCredentialEncryptionKeyOnly() {
        String metaData = getSPMetaData().replaceAll("(<(\\w+:)?KeyDescriptor) use=\"signing\"", "$1 use=\"encryption\"");
        stubFor(get(urlPathMatching("/sp-metadata.xml")).willReturn(aResponse()
                .withHeader("Content-Type", "text/xml")
                .withBody(metaData)));
        SAMLServiceProvider serviceProvider = defaultSAMLService.resolveSigningCredential(
                new SAMLServiceProvider(spEntityId, "http://localhost:8999/sp-metadata.xml"));
        assertNull(serviceProvider);
    }
}