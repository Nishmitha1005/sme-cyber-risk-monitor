package com.sme.cyberrisk.repository;

import com.sme.cyberrisk.model.PostureSnapshot;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;

import java.util.List;

@Repository
public interface PostureSnapshotRepository extends JpaRepository<PostureSnapshot, Long> {
    List<PostureSnapshot> findTop30ByOrderByRecordedAtAsc();
    List<PostureSnapshot> findAllByOrderByRecordedAtAsc();
}
