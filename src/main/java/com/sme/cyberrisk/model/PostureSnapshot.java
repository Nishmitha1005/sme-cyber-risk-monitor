package com.sme.cyberrisk.model;

import jakarta.persistence.*;
import java.time.LocalDateTime;

@Entity
@Table(name = "posture_snapshots")
public class PostureSnapshot {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(nullable = false)
    private LocalDateTime recordedAt = LocalDateTime.now();

    private int companyHealthScore;
    private int companyRiskScore;
    private int complianceScore;
    private long criticalFindings;
    private long highFindings;
    private long totalAssets;

    private String triggerSource; // SCHEDULED, MANUAL, SEEDED

    public PostureSnapshot() {}

    public PostureSnapshot(LocalDateTime recordedAt, int companyHealthScore, int companyRiskScore,
                           int complianceScore, long criticalFindings, long highFindings,
                           long totalAssets, String triggerSource) {
        this.recordedAt = recordedAt;
        this.companyHealthScore = companyHealthScore;
        this.companyRiskScore = companyRiskScore;
        this.complianceScore = complianceScore;
        this.criticalFindings = criticalFindings;
        this.highFindings = highFindings;
        this.totalAssets = totalAssets;
        this.triggerSource = triggerSource;
    }

    public Long getId() { return id; }
    public void setId(Long id) { this.id = id; }

    public LocalDateTime getRecordedAt() { return recordedAt; }
    public void setRecordedAt(LocalDateTime recordedAt) { this.recordedAt = recordedAt; }

    public int getCompanyHealthScore() { return companyHealthScore; }
    public void setCompanyHealthScore(int companyHealthScore) { this.companyHealthScore = companyHealthScore; }

    public int getCompanyRiskScore() { return companyRiskScore; }
    public void setCompanyRiskScore(int companyRiskScore) { this.companyRiskScore = companyRiskScore; }

    public int getComplianceScore() { return complianceScore; }
    public void setComplianceScore(int complianceScore) { this.complianceScore = complianceScore; }

    public long getCriticalFindings() { return criticalFindings; }
    public void setCriticalFindings(long criticalFindings) { this.criticalFindings = criticalFindings; }

    public long getHighFindings() { return highFindings; }
    public void setHighFindings(long highFindings) { this.highFindings = highFindings; }

    public long getTotalAssets() { return totalAssets; }
    public void setTotalAssets(long totalAssets) { this.totalAssets = totalAssets; }

    public String getTriggerSource() { return triggerSource; }
    public void setTriggerSource(String triggerSource) { this.triggerSource = triggerSource; }
}
