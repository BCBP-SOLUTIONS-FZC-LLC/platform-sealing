import eu.europa.esig.dss.enumerations.SignatureLevel;
import eu.europa.esig.dss.model.DSSDocument;
import eu.europa.esig.dss.model.FileDocument;
import eu.europa.esig.dss.model.x509.CertificateToken;
import eu.europa.esig.dss.pades.PAdESSignatureParameters;
import eu.europa.esig.dss.pades.signature.PAdESService;
import eu.europa.esig.dss.pdf.pdfbox.PdfBoxNativeObjectFactory;
import eu.europa.esig.dss.service.crl.OnlineCRLSource;
import eu.europa.esig.dss.service.http.commons.CommonsDataLoader;
import eu.europa.esig.dss.service.ocsp.OnlineOCSPSource;
import eu.europa.esig.dss.service.http.commons.OCSPDataLoader;
import eu.europa.esig.dss.service.http.commons.TimestampDataLoader;
import eu.europa.esig.dss.spi.DSSUtils;
import eu.europa.esig.dss.spi.validation.CommonCertificateVerifier;
import eu.europa.esig.dss.spi.x509.CommonTrustedCertificateSource;
import eu.europa.esig.dss.spi.x509.aia.DefaultAIASource;

import eu.europa.esig.dss.service.tsp.OnlineTSPSource;
import java.io.File;

public class Extend {
    public static void main(String[] a) throws Exception {
        File root = new File(a[0]), in = new File(a[1]), out = new File(a[2]);
        CommonTrustedCertificateSource trusted = new CommonTrustedCertificateSource();
        trusted.addCertificate(new CertificateToken(DSSUtils.loadCertificate(root).getCertificate()));
        CommonCertificateVerifier cv = new CommonCertificateVerifier();
        cv.setTrustedCertSources(trusted);
        OnlineOCSPSource ocsp = new OnlineOCSPSource();
        ocsp.setDataLoader(new OCSPDataLoader());
        cv.setOcspSource(ocsp);
        cv.setCrlSource(new OnlineCRLSource(new CommonsDataLoader()));
        cv.setAIASource(new DefaultAIASource(new CommonsDataLoader()));
        PAdESService svc = new PAdESService(cv);
        // Required by the PAdESLevelBaselineT constructor even for LT; unreachable on purpose so any call fails the run.
        svc.setTspSource(new OnlineTSPSource("http://127.0.0.1:1/unused"));
        svc.setPdfObjFactory(new PdfBoxNativeObjectFactory());
        PAdESSignatureParameters p = new PAdESSignatureParameters();
        p.setSignatureLevel(SignatureLevel.PAdES_BASELINE_LT);
        p.setIncludeVRIDictionary(true);
        
        DSSDocument ext = svc.extendDocument(new FileDocument(in), p);
        ext.save(out.getPath());
        System.out.println("EXTENDED " + out.length());
    }
}
