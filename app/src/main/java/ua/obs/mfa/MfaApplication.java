package ua.obs.mfa;

import java.time.Clock;
import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.context.annotation.Bean;
import org.springframework.grpc.client.GrpcChannelFactory;
import ua.obs.antifraud.api.v1.SecurityEventServiceGrpc;
import ua.obs.auth.api.v1.CustomerIdentityServiceGrpc;
import ua.obs.tls.HybridTls;

@SpringBootApplication
@EnableConfigurationProperties(WorkloadPermissions.class)
public class MfaApplication {
    public static void main(String[] args) {
        HybridTls.require();
        SpringApplication.run(MfaApplication.class, args);
    }
    @Bean Clock clock() { return Clock.systemUTC(); }
    @Bean SecurityEventServiceGrpc.SecurityEventServiceBlockingStub securityEvents(GrpcChannelFactory channels) {
        return SecurityEventServiceGrpc.newBlockingStub(channels.createChannel("anti-fraud"));
    }
    @Bean ua.obs.mfa.matrixwire.SignatureMatrixServiceGrpc.SignatureMatrixServiceBlockingStub signatureMatrix(GrpcChannelFactory channels) {
        return ua.obs.mfa.matrixwire.SignatureMatrixServiceGrpc.newBlockingStub(channels.createChannel("signature-matrix"));
    }
    @Bean CustomerIdentityServiceGrpc.CustomerIdentityServiceBlockingStub identities(GrpcChannelFactory channels) {
        return CustomerIdentityServiceGrpc.newBlockingStub(channels.createChannel("auth"));
    }
}
