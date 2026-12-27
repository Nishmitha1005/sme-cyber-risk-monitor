package com.sme.cyberrisk.model;

import jakarta.persistence.*;
import java.time.LocalDateTime;

@Entity
@Table(name = "security_alerts")
public class SecurityAlert {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(nullable = false)
    private LocalDateTime createdAt = LocalDateTime.now();

    @Enumerated(EnumType.STRING)
    @Column(nullable = false)
    private Severity severity;

    @Column(nullable = false)
    private String title;

    @Column(length = 2000)
    private String message;

    private String assetName;

    private boolean acknowledged = false;

    private String channel; // IN_APP, SCHEDULED_ALERT, EMAIL_DISPATCHED

    public SecurityAlert() {}

    public SecurityAlert(Severity severity, String title, String message, String assetName, String channel) {
        this.createdAt = LocalDateTime.now();
        this.severity = severity;
        this.title = title;
        this.message = message;
        this.assetName = assetName;
        this.acknowledged = false;
        this.channel = channel;
    }

    public Long getId() { return id; }
    public void setId(Long id) { this.id = id; }

    public LocalDateTime getCreatedAt() { return createdAt; }
    public void setCreatedAt(LocalDateTime createdAt) { this.createdAt = createdAt; }

    public Severity getSeverity() { return severity; }
    public void setSeverity(Severity severity) { this.severity = severity; }

    public String getTitle() { return title; }
    public void setTitle(String title) { this.title = title; }

    public String getMessage() { return message; }
    public void setMessage(String message) { this.message = message; }

    public String getAssetName() { return assetName; }
    public void setAssetName(String assetName) { this.assetName = assetName; }

    public boolean isAcknowledged() { return acknowledged; }
    public void setAcknowledged(boolean acknowledged) { this.acknowledged = acknowledged; }

    public String getChannel() { return channel; }
    public void setChannel(String channel) { this.channel = channel; }
}
