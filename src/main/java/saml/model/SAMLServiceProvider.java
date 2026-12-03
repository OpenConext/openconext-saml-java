package saml.model;

import lombok.Getter;
import lombok.Setter;
import org.opensaml.security.credential.Credential;

import java.util.List;

@Getter
public class SAMLServiceProvider {

    private final String entityId;
    private final String metaDataUrl;
    //All signing credentials of the SP, e.g. the current and the new one during a key rollover
    private List<Credential> credentials = List.of();
    @Setter
    private String acsLocation;

    public SAMLServiceProvider(String entityId, String metaDataUrl) {
        this.entityId = entityId;
        this.metaDataUrl = metaDataUrl;
    }

    /**
     * @return the first signing credential, or null if there is none
     */
    public Credential getCredential() {
        return credentials.isEmpty() ? null : credentials.get(0);
    }

    public void setCredential(Credential credential) {
        this.credentials = credential == null ? List.of() : List.of(credential);
    }

    public void setCredentials(List<Credential> credentials) {
        this.credentials = credentials == null ? List.of() : List.copyOf(credentials);
    }

}
