package com.sme.cyberrisk.controller;

import com.sme.cyberrisk.service.NvdThreatIntelService;
import com.sme.cyberrisk.service.PostureMonitorService;
import com.sme.cyberrisk.service.ScheduledAuditService;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.*;
import org.springframework.web.servlet.mvc.support.RedirectAttributes;

@Controller
@RequestMapping("/alerts")
public class AlertController {

    private final PostureMonitorService postureMonitorService;
    private final ScheduledAuditService scheduledAuditService;
    private final NvdThreatIntelService nvdThreatIntelService;

    public AlertController(
        PostureMonitorService postureMonitorService,
        ScheduledAuditService scheduledAuditService,
        NvdThreatIntelService nvdThreatIntelService
    ) {
        this.postureMonitorService = postureMonitorService;
        this.scheduledAuditService = scheduledAuditService;
        this.nvdThreatIntelService = nvdThreatIntelService;
    }

    @GetMapping
    public String alertsAndAutomation(Model model) {
        model.addAttribute("alerts", postureMonitorService.getRecentAlerts());
        model.addAttribute("unackCount", postureMonitorService.getUnacknowledgedAlertCount());
        model.addAttribute("notifyEmail", postureMonitorService.getNotifyEmail());
        model.addAttribute("healthThreshold", postureMonitorService.getHealthThreshold());
        model.addAttribute("schedulerStatus", scheduledAuditService.getStatus());
        model.addAttribute("vulnerabilities", nvdThreatIntelService.getAllCachedVulnerabilities());
        model.addAttribute("liveNvdCount", nvdThreatIntelService.getLiveSyncedCveCount());
        return "alerts";
    }

    @PostMapping("/{id}/ack")
    public String acknowledge(@PathVariable Long id, RedirectAttributes redirectAttributes) {
        postureMonitorService.acknowledgeAlert(id);
        redirectAttributes.addFlashAttribute("successMessage", "Security alert acknowledged.");
        return "redirect:/alerts";
    }

    @PostMapping("/ack-all")
    public String acknowledgeAll(RedirectAttributes redirectAttributes) {
        postureMonitorService.acknowledgeAll();
        redirectAttributes.addFlashAttribute("successMessage", "All security alerts marked as acknowledged.");
        return "redirect:/alerts";
    }

    @PostMapping("/nvd-sync")
    public String syncNvd(@RequestParam(name = "keyword", defaultValue = "Apache") String keyword,
                          RedirectAttributes redirectAttributes) {
        NvdThreatIntelService.SyncResult result = nvdThreatIntelService.syncKeyword(keyword, true);
        if (result.onlineSuccess()) {
            redirectAttributes.addFlashAttribute("successMessage", result.message());
        } else {
            redirectAttributes.addFlashAttribute("errorMessage", result.message());
        }
        return "redirect:/alerts";
    }

    @PostMapping("/scheduler/toggle")
    public String toggleScheduler(RedirectAttributes redirectAttributes) {
        boolean nextState = !scheduledAuditService.getStatus().enabled();
        scheduledAuditService.setSchedulerEnabled(nextState);
        redirectAttributes.addFlashAttribute("successMessage",
            "Automated @Scheduled continuous auditing is now " + (nextState ? "ENABLED" : "PAUSED") + ".");
        return "redirect:/alerts";
    }

    @PostMapping("/scheduler/run-now")
    public String runScheduledAuditNow(RedirectAttributes redirectAttributes) {
        var results = scheduledAuditService.executeBatchAudit("SCHEDULED");
        redirectAttributes.addFlashAttribute("successMessage",
            "Triggered continuous monitoring run across " + results.size() + " active assets and recorded new posture snapshot.");
        return "redirect:/alerts";
    }
}
