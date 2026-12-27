package com.sme.cyberrisk.repository;

import com.sme.cyberrisk.model.SecurityAlert;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

import java.util.List;

@Repository
public interface SecurityAlertRepository extends JpaRepository<SecurityAlert, Long> {
    List<SecurityAlert> findTop25ByOrderByCreatedAtDesc();
    long countByAcknowledgedFalse();
}
