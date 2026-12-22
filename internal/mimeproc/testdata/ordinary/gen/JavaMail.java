// Writes one message with JavaMail / Jakarta Mail (see generate.py):
// JavaMail.java <out> <logo.png> <file name>
import java.io.*;
import java.nio.file.*;
import java.util.*;
import javax.activation.DataHandler;
import javax.mail.*;
import javax.mail.internet.*;
import javax.mail.util.ByteArrayDataSource;

public class JavaMail {
    public static void main(String[] a) throws Exception {
        MimeMessage m = new MimeMessage(Session.getInstance(new Properties()));
        m.setFrom(new InternetAddress("alice@example.org", "앨리스", "UTF-8"));
        m.setRecipients(Message.RecipientType.TO, "bob@example.com");
        m.setSubject("자바 메일", "UTF-8");
        m.setSentDate(new Date(1797818400000L));
        MimeBodyPart html = new MimeBodyPart();
        html.setText("<p>안녕하세요 본문</p><img src=\"cid:logo1\">", "UTF-8", "html");
        MimeBodyPart img = new MimeBodyPart();
        byte[] png = Files.readAllBytes(Paths.get(a[1]));
        img.setDataHandler(new DataHandler(new ByteArrayDataSource(png, "image/png")));
        img.setFileName(new String(Base64.getDecoder().decode(a[2]), "UTF-8"));
        img.setDisposition(MimeBodyPart.INLINE);
        img.setContentID("<logo1>");
        m.setContent(new MimeMultipart("related", html, img));
        m.saveChanges();
        try (OutputStream o = new FileOutputStream(a[0])) {
            m.writeTo(o);
        }
    }
}
