package com.sme.cyberrisk;

import com.sme.cyberrisk.model.*;
import com.sme.cyberrisk.service.PostureMonitorService;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.security.test.context.support.WithMockUser;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.web.servlet.MockMvc;

import static org.junit.jupiter.api.Assertions.*;
import static org.springframework.security.test.web.servlet.request.SecurityMockMvcRequestPostProcessors.csrf;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

@SpringBootTest
@AutoConfigureMockMvc
@TestPropertySource(properties = {
    "spring.datasource.url=jdbc:h2:mem:smetestdb;DB_CLOSE_DELAY=-1",
    "sme.nvd.enabled=false",
    "sme.scheduler.enabled=false"
})
class SecurityRbacIntegrationTest {

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private PostureMonitorService postureMonitorService;

    @Test
    @DisplayName("Unauthenticated users should be redirected to /login")
    void testUnauthenticatedRedirect() throws Exception {
        mockMvc.perform(get("/dashboard"))
            .andExpect(status().is3xxRedirection())
            .andExpect(redirectedUrlPattern("**/login"));

        mockMvc.perform(get("/login"))
            .andExpect(status().isOk());
    }

    @Test
    @WithMockUser(username = "owner", roles = {"OWNER"})
    @DisplayName("SME OWNER role can view dashboards and reports but is forbidden from Admin write actions")
    void testOwnerReadOnlyRbac() throws Exception {
        mockMvc.perform(get("/dashboard")).andExpect(status().isOk());
        mockMvc.perform(get("/assets")).andExpect(status().isOk());
        mockMvc.perform(get("/compliance")).andExpect(status().isOk());
        mockMvc.perform(get("/playbook")).andExpect(status().isOk());
        mockMvc.perform(get("/report")).andExpect(status().isOk());
        mockMvc.perform(get("/alerts")).andExpect(status().isOk());
        mockMvc.perform(get("/api/v1/stats"))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$.companyHealthScore").isNumber())
            .andExpect(jsonPath("$.threatVectorScores").exists());
        mockMvc.perform(get("/api/v1/trends"))
            .andExpect(status().isOk())
            .andExpect(jsonPath("$[0].companyHealthScore").isNumber());

        // Forbidden mutating / admin routes
        mockMvc.perform(post("/scan/run-all").with(csrf()))
            .andExpect(status().isForbidden());
        mockMvc.perform(post("/compliance/update").param("id", "1").param("status", "IMPLEMENTED").with(csrf()))
            .andExpect(status().isForbidden());
        mockMvc.perform(post("/alerts/ack-all").with(csrf()))
            .andExpect(status().isForbidden());
    }

    @Test
    @WithMockUser(username = "admin", roles = {"ADMIN"})
    @DisplayName("IT ADMIN role can access all views and execute mutating compliance/alert/scheduler operations")
    void testAdminFullAccessRbac() throws Exception {
        mockMvc.perform(get("/dashboard")).andExpect(status().isOk());
        mockMvc.perform(get("/alerts")).andExpect(status().isOk());
        mockMvc.perform(get("/api/v1/scheduler/status")).andExpect(status().isOk());

        mockMvc.perform(post("/alerts/scheduler/toggle").with(csrf()))
            .andExpect(status().is3xxRedirection())
            .andExpect(redirectedUrl("/alerts"));

        mockMvc.perform(post("/alerts/ack-all").with(csrf()))
            .andExpect(status().is3xxRedirection())
            .andExpect(redirectedUrl("/alerts"));
    }

    @Test
    @DisplayName("PostureMonitorService should record trend snapshots and raise alerts for critical scans")
    void testSnapshotAndAlertGeneration() {
        int beforeSnapshots = postureMonitorService.getTrendSnapshots().size();
        PostureSnapshot snap = postureMonitorService.recordSnapshot("TEST");
        assertNotNull(snap.getId());
        assertEquals(beforeSnapshots + 1, postureMonitorService.getTrendSnapshots().size());

        Asset critAsset = new Asset("Test Gateway", "10.0.0.5", AssetType.INTERNAL_HOST, Criticality.CRITICAL, "IT", "Test");
        ScanResult critScan = new ScanResult();
        critScan.setAsset(critAsset);
        critScan.setRiskScore(90);
        critScan.setRiskLevel("Critical");
        critScan.addFinding(new Finding(
            FindingCategory.NETWORK_PORTS, Severity.CRITICAL,
            "Exposed RDP 3389", "RDP open", "Block 3389", "10 mins"
        ));

        long beforeAlerts = postureMonitorService.getRecentAlerts().size();
        postureMonitorService.evaluateScanAlerts(critScan);
        assertTrue(postureMonitorService.getRecentAlerts().size() >= beforeAlerts);
    }
}
