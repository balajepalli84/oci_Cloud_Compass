CREATE DATABASE IF NOT EXISTS compass CHARACTER SET utf8mb4 COLLATE utf8mb4_0900_bin;

USE compass;

CREATE TABLE IF NOT EXISTS `compass_fleet_daily` (
  `source_id` varchar(64) COLLATE utf8mb4_0900_bin NOT NULL,
  `expires_at` datetime(6) DEFAULT NULL,
  `cycle` varchar(128) COLLATE utf8mb4_0900_bin NOT NULL,
  `sid` varchar(128) COLLATE utf8mb4_0900_bin NOT NULL,
  `source` varchar(512) COLLATE utf8mb4_0900_bin DEFAULT NULL,
  `latest` json DEFAULT NULL,
  `complete` json DEFAULT NULL,
  `write_version` binary(16) DEFAULT NULL,
  PRIMARY KEY (`source_id`,`cycle`,`sid`),
  KEY `ix_expiry` (`expires_at`),
  KEY `ix_13` (`source_id`,`source`,`sid`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_bin;

CREATE TABLE IF NOT EXISTS `compass_fleet_registry` (
  `source_id` varchar(64) COLLATE utf8mb4_0900_bin NOT NULL,
  `expires_at` datetime(6) DEFAULT NULL,
  `publisher` varchar(128) COLLATE utf8mb4_0900_bin NOT NULL,
  `source` varchar(512) COLLATE utf8mb4_0900_bin DEFAULT NULL,
  `info` json DEFAULT NULL,
  `write_version` binary(16) DEFAULT NULL,
  PRIMARY KEY (`source_id`,`publisher`),
  KEY `ix_expiry` (`expires_at`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_bin;

CREATE TABLE IF NOT EXISTS `compass_fleet_runs` (
  `source_id` varchar(64) COLLATE utf8mb4_0900_bin NOT NULL,
  `expires_at` datetime(6) DEFAULT NULL,
  `sid` varchar(128) COLLATE utf8mb4_0900_bin NOT NULL,
  `source` varchar(512) COLLATE utf8mb4_0900_bin DEFAULT NULL,
  `run` varchar(128) COLLATE utf8mb4_0900_bin NOT NULL,
  `checksum` longtext COLLATE utf8mb4_0900_bin,
  `received` varchar(128) COLLATE utf8mb4_0900_bin DEFAULT NULL,
  `report` json DEFAULT NULL,
  `write_version` binary(16) DEFAULT NULL,
  PRIMARY KEY (`source_id`,`sid`,`run`),
  KEY `ix_expiry` (`expires_at`),
  KEY `ix_12` (`source_id`,`source`,`received`),
  KEY `ix_13` (`source_id`,`source`,`sid`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_bin;

CREATE TABLE IF NOT EXISTS `compass_page_activity` (
  `source_id` varchar(64) COLLATE utf8mb4_0900_bin NOT NULL,
  `expires_at` datetime(6) DEFAULT NULL,
  `tid` varchar(128) COLLATE utf8mb4_0900_bin NOT NULL,
  `rkey` varchar(128) COLLATE utf8mb4_0900_bin NOT NULL,
  `rtime` bigint NOT NULL,
  `eid` varchar(128) COLLATE utf8mb4_0900_bin NOT NULL,
  `event_time` bigint DEFAULT NULL,
  `service` varchar(128) COLLATE utf8mb4_0900_bin DEFAULT NULL,
  `operation` longtext COLLATE utf8mb4_0900_bin,
  `category` longtext COLLATE utf8mb4_0900_bin,
  `actor_key` varchar(128) COLLATE utf8mb4_0900_bin DEFAULT NULL,
  `actor` json DEFAULT NULL,
  `cmp_key` varchar(128) COLLATE utf8mb4_0900_bin DEFAULT NULL,
  `region` varchar(128) COLLATE utf8mb4_0900_bin DEFAULT NULL,
  `request_id` longtext COLLATE utf8mb4_0900_bin,
  `record` json DEFAULT NULL,
  `facets` json DEFAULT NULL,
  `write_version` binary(16) DEFAULT NULL,
  PRIMARY KEY (`source_id`,`tid`,`rkey`,`rtime`,`eid`),
  KEY `ix_expiry` (`expires_at`),
  KEY `ix_1` (`source_id`,`tid`,`service`,`region`),
  KEY `ix_4` (`source_id`,`tid`,`event_time`),
  KEY `ix_7` (`source_id`,`tid`,`actor_key`,`event_time`),
  KEY `ix_compass_range` (`source_id`,`tid`,`rtime`,`rkey`,`eid`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_bin;

CREATE TABLE IF NOT EXISTS `compass_page_changes` (
  `source_id` varchar(64) COLLATE utf8mb4_0900_bin NOT NULL,
  `expires_at` datetime(6) DEFAULT NULL,
  `tid` varchar(128) COLLATE utf8mb4_0900_bin NOT NULL,
  `rkey` varchar(128) COLLATE utf8mb4_0900_bin NOT NULL,
  `rtime` bigint NOT NULL,
  `cid` varchar(128) COLLATE utf8mb4_0900_bin NOT NULL,
  `changed_at` bigint DEFAULT NULL,
  `detected_at` bigint DEFAULT NULL,
  `seq` int DEFAULT NULL,
  `op` longtext COLLATE utf8mb4_0900_bin,
  `paths` json DEFAULT NULL,
  `diff` json DEFAULT NULL,
  `diff_ref` longtext COLLATE utf8mb4_0900_bin,
  `run_id` varchar(128) COLLATE utf8mb4_0900_bin DEFAULT NULL,
  `actor` json DEFAULT NULL,
  `time_source` longtext COLLATE utf8mb4_0900_bin,
  `record` json DEFAULT NULL,
  `rtype` varchar(128) COLLATE utf8mb4_0900_bin DEFAULT NULL,
  `service` varchar(128) COLLATE utf8mb4_0900_bin DEFAULT NULL,
  `cmp_key` varchar(128) COLLATE utf8mb4_0900_bin DEFAULT NULL,
  `facets` json DEFAULT NULL,
  `write_version` binary(16) DEFAULT NULL,
  PRIMARY KEY (`source_id`,`tid`,`rkey`,`rtime`,`cid`),
  KEY `ix_expiry` (`expires_at`),
  KEY `ix_3` (`source_id`,`tid`,`cmp_key`,`rtype`),
  KEY `ix_5` (`source_id`,`tid`,`changed_at`),
  KEY `ix_6` (`source_id`,`tid`,`run_id`),
  KEY `ix_compass_range` (`source_id`,`tid`,`rtime`,`rkey`,`cid`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_bin;

CREATE TABLE IF NOT EXISTS `compass_page_findings` (
  `source_id` varchar(64) COLLATE utf8mb4_0900_bin NOT NULL,
  `expires_at` datetime(6) DEFAULT NULL,
  `tid` varchar(128) COLLATE utf8mb4_0900_bin NOT NULL,
  `rkey` varchar(128) COLLATE utf8mb4_0900_bin NOT NULL,
  `fid` varchar(128) COLLATE utf8mb4_0900_bin NOT NULL,
  `fkey` longtext COLLATE utf8mb4_0900_bin,
  `rule_id` varchar(128) COLLATE utf8mb4_0900_bin DEFAULT NULL,
  `rule_check` longtext COLLATE utf8mb4_0900_bin,
  `cis_control` longtext COLLATE utf8mb4_0900_bin,
  `cis_level` int DEFAULT NULL,
  `status` varchar(128) COLLATE utf8mb4_0900_bin DEFAULT NULL,
  `severity` varchar(128) COLLATE utf8mb4_0900_bin DEFAULT NULL,
  `sev_rank` int DEFAULT NULL,
  `state` varchar(128) COLLATE utf8mb4_0900_bin DEFAULT NULL,
  `first_seen` bigint DEFAULT NULL,
  `last_seen` bigint DEFAULT NULL,
  `resolved_at` bigint DEFAULT NULL,
  `last_run` longtext COLLATE utf8mb4_0900_bin,
  `segments` json DEFAULT NULL,
  `rtype` varchar(128) COLLATE utf8mb4_0900_bin DEFAULT NULL,
  `service` varchar(128) COLLATE utf8mb4_0900_bin DEFAULT NULL,
  `region` varchar(128) COLLATE utf8mb4_0900_bin DEFAULT NULL,
  `cmp_key` varchar(128) COLLATE utf8mb4_0900_bin DEFAULT NULL,
  `message` longtext COLLATE utf8mb4_0900_bin,
  `summary` json DEFAULT NULL,
  `facets` json DEFAULT NULL,
  `write_version` binary(16) DEFAULT NULL,
  PRIMARY KEY (`source_id`,`tid`,`rkey`,`fid`),
  KEY `ix_expiry` (`expires_at`),
  KEY `ix_0` (`source_id`,`tid`,`status`,`sev_rank`,`last_seen`),
  KEY `ix_1` (`source_id`,`tid`,`service`,`region`),
  KEY `ix_2` (`source_id`,`tid`,`rule_id`,`state`),
  KEY `ix_3` (`source_id`,`tid`,`cmp_key`,`rtype`),
  KEY `ix_compass_range` (`source_id`,`tid`,`last_seen`,`rkey`,`fid`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_bin;

CREATE TABLE IF NOT EXISTS `compass_page_profiles` (
  `source_id` varchar(64) COLLATE utf8mb4_0900_bin NOT NULL,
  `expires_at` datetime(6) DEFAULT NULL,
  `docid` varchar(128) COLLATE utf8mb4_0900_bin NOT NULL,
  `segment` int NOT NULL,
  `kind` varchar(128) COLLATE utf8mb4_0900_bin DEFAULT NULL,
  `name` longtext COLLATE utf8mb4_0900_bin,
  `rootkey` varchar(128) COLLATE utf8mb4_0900_bin DEFAULT NULL,
  `slicekey` varchar(128) COLLATE utf8mb4_0900_bin DEFAULT NULL,
  `stamp` varchar(128) COLLATE utf8mb4_0900_bin DEFAULT NULL,
  `versionid` longtext COLLATE utf8mb4_0900_bin,
  `bytecount` bigint DEFAULT NULL,
  `blobid` longtext COLLATE utf8mb4_0900_bin,
  `parts` int DEFAULT NULL,
  `content` longtext COLLATE utf8mb4_0900_bin,
  `write_version` binary(16) DEFAULT NULL,
  PRIMARY KEY (`source_id`,`docid`,`segment`),
  KEY `ix_expiry` (`expires_at`),
  KEY `ix_10` (`source_id`,`kind`,`stamp`),
  KEY `ix_11` (`source_id`,`rootkey`,`slicekey`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_bin;

CREATE TABLE IF NOT EXISTS `compass_v2_activity` (
  `source_id` varchar(64) COLLATE utf8mb4_0900_bin NOT NULL,
  `expires_at` datetime(6) DEFAULT NULL,
  `docid` varchar(128) COLLATE utf8mb4_0900_bin NOT NULL,
  `segment` int NOT NULL,
  `kind` varchar(128) COLLATE utf8mb4_0900_bin DEFAULT NULL,
  `name` longtext COLLATE utf8mb4_0900_bin,
  `rootkey` varchar(128) COLLATE utf8mb4_0900_bin DEFAULT NULL,
  `slicekey` varchar(128) COLLATE utf8mb4_0900_bin DEFAULT NULL,
  `stamp` varchar(128) COLLATE utf8mb4_0900_bin DEFAULT NULL,
  `versionid` longtext COLLATE utf8mb4_0900_bin,
  `bytecount` bigint DEFAULT NULL,
  `blobid` longtext COLLATE utf8mb4_0900_bin,
  `parts` int DEFAULT NULL,
  `content` longtext COLLATE utf8mb4_0900_bin,
  `eventday` longtext COLLATE utf8mb4_0900_bin,
  `resourcekeys` json DEFAULT NULL,
  `write_version` binary(16) DEFAULT NULL,
  PRIMARY KEY (`source_id`,`docid`,`segment`),
  KEY `ix_expiry` (`expires_at`),
  KEY `ix_10` (`source_id`,`kind`,`stamp`),
  KEY `ix_11` (`source_id`,`rootkey`,`slicekey`),
  KEY `ix_compass_range` (`source_id`,`rootkey`,`eventday`(10))
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_bin;

CREATE TABLE IF NOT EXISTS `compass_v2_findings` (
  `source_id` varchar(64) COLLATE utf8mb4_0900_bin NOT NULL,
  `expires_at` datetime(6) DEFAULT NULL,
  `docid` varchar(128) COLLATE utf8mb4_0900_bin NOT NULL,
  `segment` int NOT NULL,
  `kind` varchar(128) COLLATE utf8mb4_0900_bin DEFAULT NULL,
  `name` longtext COLLATE utf8mb4_0900_bin,
  `rootkey` varchar(128) COLLATE utf8mb4_0900_bin DEFAULT NULL,
  `slicekey` varchar(128) COLLATE utf8mb4_0900_bin DEFAULT NULL,
  `stamp` varchar(128) COLLATE utf8mb4_0900_bin DEFAULT NULL,
  `versionid` longtext COLLATE utf8mb4_0900_bin,
  `bytecount` bigint DEFAULT NULL,
  `blobid` longtext COLLATE utf8mb4_0900_bin,
  `parts` int DEFAULT NULL,
  `content` longtext COLLATE utf8mb4_0900_bin,
  `eventday` longtext COLLATE utf8mb4_0900_bin,
  `resourcekeys` json DEFAULT NULL,
  `write_version` binary(16) DEFAULT NULL,
  PRIMARY KEY (`source_id`,`docid`,`segment`),
  KEY `ix_expiry` (`expires_at`),
  KEY `ix_10` (`source_id`,`kind`,`stamp`),
  KEY `ix_11` (`source_id`,`rootkey`,`slicekey`),
  KEY `ix_compass_range` (`source_id`,`kind`,`eventday`(10))
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_bin;

CREATE TABLE IF NOT EXISTS `compass_v2_history` (
  `source_id` varchar(64) COLLATE utf8mb4_0900_bin NOT NULL,
  `expires_at` datetime(6) DEFAULT NULL,
  `docid` varchar(128) COLLATE utf8mb4_0900_bin NOT NULL,
  `segment` int NOT NULL,
  `kind` varchar(128) COLLATE utf8mb4_0900_bin DEFAULT NULL,
  `name` longtext COLLATE utf8mb4_0900_bin,
  `rootkey` varchar(128) COLLATE utf8mb4_0900_bin DEFAULT NULL,
  `slicekey` varchar(128) COLLATE utf8mb4_0900_bin DEFAULT NULL,
  `stamp` varchar(128) COLLATE utf8mb4_0900_bin DEFAULT NULL,
  `versionid` longtext COLLATE utf8mb4_0900_bin,
  `bytecount` bigint DEFAULT NULL,
  `blobid` longtext COLLATE utf8mb4_0900_bin,
  `parts` int DEFAULT NULL,
  `content` longtext COLLATE utf8mb4_0900_bin,
  `eventday` longtext COLLATE utf8mb4_0900_bin,
  `resourcekeys` json DEFAULT NULL,
  `write_version` binary(16) DEFAULT NULL,
  PRIMARY KEY (`source_id`,`docid`,`segment`),
  KEY `ix_expiry` (`expires_at`),
  KEY `ix_10` (`source_id`,`kind`,`stamp`),
  KEY `ix_11` (`source_id`,`rootkey`,`slicekey`),
  KEY `ix_compass_range` (`source_id`,`rootkey`,`eventday`(10))
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_bin;

CREATE TABLE IF NOT EXISTS `compass_v3_resource` (
  `source_id` varchar(64) COLLATE utf8mb4_0900_bin NOT NULL,
  `expires_at` datetime(6) DEFAULT NULL,
  `tid` varchar(128) COLLATE utf8mb4_0900_bin NOT NULL,
  `rkey` varchar(128) COLLATE utf8mb4_0900_bin NOT NULL,
  `ocid` varchar(512) COLLATE utf8mb4_0900_bin DEFAULT NULL,
  `rtype` varchar(128) COLLATE utf8mb4_0900_bin DEFAULT NULL,
  `service` varchar(128) COLLATE utf8mb4_0900_bin DEFAULT NULL,
  `region` varchar(128) COLLATE utf8mb4_0900_bin DEFAULT NULL,
  `name` longtext COLLATE utf8mb4_0900_bin,
  `cmp_key` varchar(128) COLLATE utf8mb4_0900_bin DEFAULT NULL,
  `compartment_id` longtext COLLATE utf8mb4_0900_bin,
  `compartment_path` longtext COLLATE utf8mb4_0900_bin,
  `lifecycle` varchar(128) COLLATE utf8mb4_0900_bin DEFAULT NULL,
  `first_seen` bigint DEFAULT NULL,
  `last_seen` bigint DEFAULT NULL,
  `deleted_at` bigint DEFAULT NULL,
  `config_hash` longtext COLLATE utf8mb4_0900_bin,
  `config` json DEFAULT NULL,
  `config_ref` longtext COLLATE utf8mb4_0900_bin,
  `facets` json DEFAULT NULL,
  `write_version` binary(16) DEFAULT NULL,
  PRIMARY KEY (`source_id`,`tid`,`rkey`),
  KEY `ix_expiry` (`expires_at`),
  KEY `ix_1` (`source_id`,`tid`,`service`,`region`),
  KEY `ix_3` (`source_id`,`tid`,`cmp_key`,`rtype`),
  KEY `ix_8` (`source_id`,`tid`,`ocid`),
  KEY `ix_9` (`source_id`,`tid`,`lifecycle`,`last_seen`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_bin;

CREATE TABLE IF NOT EXISTS `compass_v3_resource_change` (
  `source_id` varchar(64) COLLATE utf8mb4_0900_bin NOT NULL,
  `expires_at` datetime(6) DEFAULT NULL,
  `tid` varchar(128) COLLATE utf8mb4_0900_bin NOT NULL,
  `rkey` varchar(128) COLLATE utf8mb4_0900_bin NOT NULL,
  `rtime` bigint NOT NULL,
  `cid` varchar(128) COLLATE utf8mb4_0900_bin NOT NULL,
  `changed_at` bigint DEFAULT NULL,
  `detected_at` bigint DEFAULT NULL,
  `seq` int DEFAULT NULL,
  `op` longtext COLLATE utf8mb4_0900_bin,
  `paths` json DEFAULT NULL,
  `diff` json DEFAULT NULL,
  `diff_ref` longtext COLLATE utf8mb4_0900_bin,
  `run_id` varchar(128) COLLATE utf8mb4_0900_bin DEFAULT NULL,
  `actor` json DEFAULT NULL,
  `time_source` longtext COLLATE utf8mb4_0900_bin,
  `record` json DEFAULT NULL,
  `rtype` varchar(128) COLLATE utf8mb4_0900_bin DEFAULT NULL,
  `service` varchar(128) COLLATE utf8mb4_0900_bin DEFAULT NULL,
  `cmp_key` varchar(128) COLLATE utf8mb4_0900_bin DEFAULT NULL,
  `facets` json DEFAULT NULL,
  `write_version` binary(16) DEFAULT NULL,
  PRIMARY KEY (`source_id`,`tid`,`rkey`,`rtime`,`cid`),
  KEY `ix_expiry` (`expires_at`),
  KEY `ix_3` (`source_id`,`tid`,`cmp_key`,`rtype`),
  KEY `ix_5` (`source_id`,`tid`,`changed_at`),
  KEY `ix_6` (`source_id`,`tid`,`run_id`),
  KEY `ix_compass_range` (`source_id`,`tid`,`rtime`,`rkey`,`cid`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_bin;

CREATE TABLE IF NOT EXISTS `compass_v3_resource_event` (
  `source_id` varchar(64) COLLATE utf8mb4_0900_bin NOT NULL,
  `expires_at` datetime(6) DEFAULT NULL,
  `tid` varchar(128) COLLATE utf8mb4_0900_bin NOT NULL,
  `rkey` varchar(128) COLLATE utf8mb4_0900_bin NOT NULL,
  `rtime` bigint NOT NULL,
  `eid` varchar(128) COLLATE utf8mb4_0900_bin NOT NULL,
  `event_time` bigint DEFAULT NULL,
  `service` varchar(128) COLLATE utf8mb4_0900_bin DEFAULT NULL,
  `operation` longtext COLLATE utf8mb4_0900_bin,
  `category` longtext COLLATE utf8mb4_0900_bin,
  `actor_key` varchar(128) COLLATE utf8mb4_0900_bin DEFAULT NULL,
  `actor` json DEFAULT NULL,
  `cmp_key` varchar(128) COLLATE utf8mb4_0900_bin DEFAULT NULL,
  `region` varchar(128) COLLATE utf8mb4_0900_bin DEFAULT NULL,
  `request_id` longtext COLLATE utf8mb4_0900_bin,
  `record` json DEFAULT NULL,
  `facets` json DEFAULT NULL,
  `write_version` binary(16) DEFAULT NULL,
  PRIMARY KEY (`source_id`,`tid`,`rkey`,`rtime`,`eid`),
  KEY `ix_expiry` (`expires_at`),
  KEY `ix_1` (`source_id`,`tid`,`service`,`region`),
  KEY `ix_4` (`source_id`,`tid`,`event_time`),
  KEY `ix_7` (`source_id`,`tid`,`actor_key`,`event_time`),
  KEY `ix_compass_range` (`source_id`,`tid`,`rtime`,`rkey`,`eid`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_bin;

CREATE TABLE IF NOT EXISTS `compass_v3_resource_finding` (
  `source_id` varchar(64) COLLATE utf8mb4_0900_bin NOT NULL,
  `expires_at` datetime(6) DEFAULT NULL,
  `tid` varchar(128) COLLATE utf8mb4_0900_bin NOT NULL,
  `rkey` varchar(128) COLLATE utf8mb4_0900_bin NOT NULL,
  `fid` varchar(128) COLLATE utf8mb4_0900_bin NOT NULL,
  `fkey` longtext COLLATE utf8mb4_0900_bin,
  `rule_id` varchar(128) COLLATE utf8mb4_0900_bin DEFAULT NULL,
  `rule_check` longtext COLLATE utf8mb4_0900_bin,
  `cis_control` longtext COLLATE utf8mb4_0900_bin,
  `cis_level` int DEFAULT NULL,
  `status` varchar(128) COLLATE utf8mb4_0900_bin DEFAULT NULL,
  `severity` varchar(128) COLLATE utf8mb4_0900_bin DEFAULT NULL,
  `sev_rank` int DEFAULT NULL,
  `state` varchar(128) COLLATE utf8mb4_0900_bin DEFAULT NULL,
  `first_seen` bigint DEFAULT NULL,
  `last_seen` bigint DEFAULT NULL,
  `resolved_at` bigint DEFAULT NULL,
  `last_run` longtext COLLATE utf8mb4_0900_bin,
  `segments` json DEFAULT NULL,
  `rtype` varchar(128) COLLATE utf8mb4_0900_bin DEFAULT NULL,
  `service` varchar(128) COLLATE utf8mb4_0900_bin DEFAULT NULL,
  `region` varchar(128) COLLATE utf8mb4_0900_bin DEFAULT NULL,
  `cmp_key` varchar(128) COLLATE utf8mb4_0900_bin DEFAULT NULL,
  `message` longtext COLLATE utf8mb4_0900_bin,
  `summary` json DEFAULT NULL,
  `facets` json DEFAULT NULL,
  `write_version` binary(16) DEFAULT NULL,
  PRIMARY KEY (`source_id`,`tid`,`rkey`,`fid`),
  KEY `ix_expiry` (`expires_at`),
  KEY `ix_0` (`source_id`,`tid`,`status`,`sev_rank`,`last_seen`),
  KEY `ix_1` (`source_id`,`tid`,`service`,`region`),
  KEY `ix_2` (`source_id`,`tid`,`rule_id`,`state`),
  KEY `ix_3` (`source_id`,`tid`,`cmp_key`,`rtype`),
  KEY `ix_compass_range` (`source_id`,`tid`,`last_seen`,`rkey`,`fid`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_bin;

CREATE TABLE IF NOT EXISTS `compass_v3_resource_finding_check` (
  `source_id` varchar(64) COLLATE utf8mb4_0900_bin NOT NULL,
  `expires_at` datetime(6) DEFAULT NULL,
  `tid` varchar(128) COLLATE utf8mb4_0900_bin NOT NULL,
  `rkey` varchar(128) COLLATE utf8mb4_0900_bin NOT NULL,
  `fid` varchar(128) COLLATE utf8mb4_0900_bin NOT NULL,
  `at` bigint NOT NULL,
  `run_id` varchar(128) COLLATE utf8mb4_0900_bin DEFAULT NULL,
  `status` varchar(128) COLLATE utf8mb4_0900_bin DEFAULT NULL,
  `state` varchar(128) COLLATE utf8mb4_0900_bin DEFAULT NULL,
  `evidence_ref` longtext COLLATE utf8mb4_0900_bin,
  `write_version` binary(16) DEFAULT NULL,
  PRIMARY KEY (`source_id`,`tid`,`rkey`,`fid`,`at`),
  KEY `ix_expiry` (`expires_at`),
  KEY `ix_6` (`source_id`,`tid`,`run_id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_bin;

CREATE TABLE IF NOT EXISTS `compass_v3_rollup` (
  `source_id` varchar(64) COLLATE utf8mb4_0900_bin NOT NULL,
  `expires_at` datetime(6) DEFAULT NULL,
  `tid` varchar(128) COLLATE utf8mb4_0900_bin NOT NULL,
  `day` varchar(128) COLLATE utf8mb4_0900_bin NOT NULL,
  `dim` varchar(384) COLLATE utf8mb4_0900_bin NOT NULL,
  `counts` json DEFAULT NULL,
  `updated` bigint DEFAULT NULL,
  `write_version` binary(16) DEFAULT NULL,
  PRIMARY KEY (`source_id`,`tid`,`day`,`dim`),
  KEY `ix_expiry` (`expires_at`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_bin;

CREATE TABLE IF NOT EXISTS `compass_v3_tenant` (
  `source_id` varchar(64) COLLATE utf8mb4_0900_bin NOT NULL,
  `expires_at` datetime(6) DEFAULT NULL,
  `tid` varchar(128) COLLATE utf8mb4_0900_bin NOT NULL,
  `tenancy_ocid` longtext COLLATE utf8mb4_0900_bin,
  `name` longtext COLLATE utf8mb4_0900_bin,
  `home_region` longtext COLLATE utf8mb4_0900_bin,
  `regions` json DEFAULT NULL,
  `status` varchar(128) COLLATE utf8mb4_0900_bin DEFAULT NULL,
  `retention` json DEFAULT NULL,
  `created` bigint DEFAULT NULL,
  `write_version` binary(16) DEFAULT NULL,
  PRIMARY KEY (`source_id`,`tid`),
  KEY `ix_expiry` (`expires_at`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_bin;

CREATE TABLE IF NOT EXISTS `compass_v3_tenant_admin_log` (
  `source_id` varchar(64) COLLATE utf8mb4_0900_bin NOT NULL,
  `expires_at` datetime(6) DEFAULT NULL,
  `tid` varchar(128) COLLATE utf8mb4_0900_bin NOT NULL,
  `rtime` bigint NOT NULL,
  `id` varchar(128) COLLATE utf8mb4_0900_bin NOT NULL,
  `at` bigint DEFAULT NULL,
  `actor` json DEFAULT NULL,
  `action` longtext COLLATE utf8mb4_0900_bin,
  `target` longtext COLLATE utf8mb4_0900_bin,
  `detail` json DEFAULT NULL,
  `write_version` binary(16) DEFAULT NULL,
  PRIMARY KEY (`source_id`,`tid`,`rtime`,`id`),
  KEY `ix_expiry` (`expires_at`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_bin;

CREATE TABLE IF NOT EXISTS `compass_v3_tenant_doc` (
  `source_id` varchar(64) COLLATE utf8mb4_0900_bin NOT NULL,
  `expires_at` datetime(6) DEFAULT NULL,
  `tid` varchar(128) COLLATE utf8mb4_0900_bin NOT NULL,
  `name` varchar(512) COLLATE utf8mb4_0900_bin NOT NULL,
  `rev` bigint NOT NULL,
  `saved` bigint DEFAULT NULL,
  `saved_by` longtext COLLATE utf8mb4_0900_bin,
  `body` json DEFAULT NULL,
  `body_ref` longtext COLLATE utf8mb4_0900_bin,
  `write_version` binary(16) DEFAULT NULL,
  PRIMARY KEY (`source_id`,`tid`,`name`,`rev`),
  KEY `ix_expiry` (`expires_at`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_bin;

CREATE TABLE IF NOT EXISTS `compass_v3_tenant_run` (
  `source_id` varchar(64) COLLATE utf8mb4_0900_bin NOT NULL,
  `expires_at` datetime(6) DEFAULT NULL,
  `tid` varchar(128) COLLATE utf8mb4_0900_bin NOT NULL,
  `run_at` bigint NOT NULL,
  `part` varchar(128) COLLATE utf8mb4_0900_bin NOT NULL,
  `run_id` varchar(128) COLLATE utf8mb4_0900_bin DEFAULT NULL,
  `status` varchar(128) COLLATE utf8mb4_0900_bin DEFAULT NULL,
  `body` json DEFAULT NULL,
  `write_version` binary(16) DEFAULT NULL,
  PRIMARY KEY (`source_id`,`tid`,`run_at`,`part`),
  KEY `ix_expiry` (`expires_at`),
  KEY `ix_6` (`source_id`,`tid`,`run_id`)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4 COLLATE=utf8mb4_0900_bin;

CREATE OR REPLACE SQL SECURITY INVOKER VIEW live_compass_fleet_daily AS select `compass`.`compass_fleet_daily`.`source_id` AS `source_id`,`compass`.`compass_fleet_daily`.`expires_at` AS `expires_at`,`compass`.`compass_fleet_daily`.`cycle` AS `cycle`,`compass`.`compass_fleet_daily`.`sid` AS `sid`,`compass`.`compass_fleet_daily`.`source` AS `source`,`compass`.`compass_fleet_daily`.`latest` AS `latest`,`compass`.`compass_fleet_daily`.`complete` AS `complete` from `compass`.`compass_fleet_daily` where ((`compass`.`compass_fleet_daily`.`expires_at` is null) or (`compass`.`compass_fleet_daily`.`expires_at` > utc_timestamp(6)));

CREATE OR REPLACE SQL SECURITY INVOKER VIEW live_compass_fleet_registry AS select `compass`.`compass_fleet_registry`.`source_id` AS `source_id`,`compass`.`compass_fleet_registry`.`expires_at` AS `expires_at`,`compass`.`compass_fleet_registry`.`publisher` AS `publisher`,`compass`.`compass_fleet_registry`.`source` AS `source`,`compass`.`compass_fleet_registry`.`info` AS `info` from `compass`.`compass_fleet_registry` where ((`compass`.`compass_fleet_registry`.`expires_at` is null) or (`compass`.`compass_fleet_registry`.`expires_at` > utc_timestamp(6)));

CREATE OR REPLACE SQL SECURITY INVOKER VIEW live_compass_fleet_runs AS select `compass`.`compass_fleet_runs`.`source_id` AS `source_id`,`compass`.`compass_fleet_runs`.`expires_at` AS `expires_at`,`compass`.`compass_fleet_runs`.`sid` AS `sid`,`compass`.`compass_fleet_runs`.`source` AS `source`,`compass`.`compass_fleet_runs`.`run` AS `run`,`compass`.`compass_fleet_runs`.`checksum` AS `checksum`,`compass`.`compass_fleet_runs`.`received` AS `received`,`compass`.`compass_fleet_runs`.`report` AS `report` from `compass`.`compass_fleet_runs` where ((`compass`.`compass_fleet_runs`.`expires_at` is null) or (`compass`.`compass_fleet_runs`.`expires_at` > utc_timestamp(6)));

CREATE OR REPLACE SQL SECURITY INVOKER VIEW live_compass_page_activity AS select `compass`.`compass_page_activity`.`source_id` AS `source_id`,`compass`.`compass_page_activity`.`expires_at` AS `expires_at`,`compass`.`compass_page_activity`.`tid` AS `tid`,`compass`.`compass_page_activity`.`rkey` AS `rkey`,`compass`.`compass_page_activity`.`rtime` AS `rtime`,`compass`.`compass_page_activity`.`eid` AS `eid`,`compass`.`compass_page_activity`.`event_time` AS `event_time`,`compass`.`compass_page_activity`.`service` AS `service`,`compass`.`compass_page_activity`.`operation` AS `operation`,`compass`.`compass_page_activity`.`category` AS `category`,`compass`.`compass_page_activity`.`actor_key` AS `actor_key`,`compass`.`compass_page_activity`.`actor` AS `actor`,`compass`.`compass_page_activity`.`cmp_key` AS `cmp_key`,`compass`.`compass_page_activity`.`region` AS `region`,`compass`.`compass_page_activity`.`request_id` AS `request_id`,`compass`.`compass_page_activity`.`record` AS `record`,`compass`.`compass_page_activity`.`facets` AS `facets` from `compass`.`compass_page_activity` where ((`compass`.`compass_page_activity`.`expires_at` is null) or (`compass`.`compass_page_activity`.`expires_at` > utc_timestamp(6)));

CREATE OR REPLACE SQL SECURITY INVOKER VIEW live_compass_page_changes AS select `compass`.`compass_page_changes`.`source_id` AS `source_id`,`compass`.`compass_page_changes`.`expires_at` AS `expires_at`,`compass`.`compass_page_changes`.`tid` AS `tid`,`compass`.`compass_page_changes`.`rkey` AS `rkey`,`compass`.`compass_page_changes`.`rtime` AS `rtime`,`compass`.`compass_page_changes`.`cid` AS `cid`,`compass`.`compass_page_changes`.`changed_at` AS `changed_at`,`compass`.`compass_page_changes`.`detected_at` AS `detected_at`,`compass`.`compass_page_changes`.`seq` AS `seq`,`compass`.`compass_page_changes`.`op` AS `op`,`compass`.`compass_page_changes`.`paths` AS `paths`,`compass`.`compass_page_changes`.`diff` AS `diff`,`compass`.`compass_page_changes`.`diff_ref` AS `diff_ref`,`compass`.`compass_page_changes`.`run_id` AS `run_id`,`compass`.`compass_page_changes`.`actor` AS `actor`,`compass`.`compass_page_changes`.`time_source` AS `time_source`,`compass`.`compass_page_changes`.`record` AS `record`,`compass`.`compass_page_changes`.`rtype` AS `rtype`,`compass`.`compass_page_changes`.`service` AS `service`,`compass`.`compass_page_changes`.`cmp_key` AS `cmp_key`,`compass`.`compass_page_changes`.`facets` AS `facets` from `compass`.`compass_page_changes` where ((`compass`.`compass_page_changes`.`expires_at` is null) or (`compass`.`compass_page_changes`.`expires_at` > utc_timestamp(6)));

CREATE OR REPLACE SQL SECURITY INVOKER VIEW live_compass_page_findings AS select `compass`.`compass_page_findings`.`source_id` AS `source_id`,`compass`.`compass_page_findings`.`expires_at` AS `expires_at`,`compass`.`compass_page_findings`.`tid` AS `tid`,`compass`.`compass_page_findings`.`rkey` AS `rkey`,`compass`.`compass_page_findings`.`fid` AS `fid`,`compass`.`compass_page_findings`.`fkey` AS `fkey`,`compass`.`compass_page_findings`.`rule_id` AS `rule_id`,`compass`.`compass_page_findings`.`rule_check` AS `rule_check`,`compass`.`compass_page_findings`.`cis_control` AS `cis_control`,`compass`.`compass_page_findings`.`cis_level` AS `cis_level`,`compass`.`compass_page_findings`.`status` AS `status`,`compass`.`compass_page_findings`.`severity` AS `severity`,`compass`.`compass_page_findings`.`sev_rank` AS `sev_rank`,`compass`.`compass_page_findings`.`state` AS `state`,`compass`.`compass_page_findings`.`first_seen` AS `first_seen`,`compass`.`compass_page_findings`.`last_seen` AS `last_seen`,`compass`.`compass_page_findings`.`resolved_at` AS `resolved_at`,`compass`.`compass_page_findings`.`last_run` AS `last_run`,`compass`.`compass_page_findings`.`segments` AS `segments`,`compass`.`compass_page_findings`.`rtype` AS `rtype`,`compass`.`compass_page_findings`.`service` AS `service`,`compass`.`compass_page_findings`.`region` AS `region`,`compass`.`compass_page_findings`.`cmp_key` AS `cmp_key`,`compass`.`compass_page_findings`.`message` AS `message`,`compass`.`compass_page_findings`.`summary` AS `summary`,`compass`.`compass_page_findings`.`facets` AS `facets` from `compass`.`compass_page_findings` where ((`compass`.`compass_page_findings`.`expires_at` is null) or (`compass`.`compass_page_findings`.`expires_at` > utc_timestamp(6)));

CREATE OR REPLACE SQL SECURITY INVOKER VIEW live_compass_page_profiles AS select `compass`.`compass_page_profiles`.`source_id` AS `source_id`,`compass`.`compass_page_profiles`.`expires_at` AS `expires_at`,`compass`.`compass_page_profiles`.`docid` AS `docid`,`compass`.`compass_page_profiles`.`segment` AS `segment`,`compass`.`compass_page_profiles`.`kind` AS `kind`,`compass`.`compass_page_profiles`.`name` AS `name`,`compass`.`compass_page_profiles`.`rootkey` AS `rootkey`,`compass`.`compass_page_profiles`.`slicekey` AS `slicekey`,`compass`.`compass_page_profiles`.`stamp` AS `stamp`,`compass`.`compass_page_profiles`.`versionid` AS `versionid`,`compass`.`compass_page_profiles`.`bytecount` AS `bytecount`,`compass`.`compass_page_profiles`.`blobid` AS `blobid`,`compass`.`compass_page_profiles`.`parts` AS `parts`,`compass`.`compass_page_profiles`.`content` AS `content` from `compass`.`compass_page_profiles` where ((`compass`.`compass_page_profiles`.`expires_at` is null) or (`compass`.`compass_page_profiles`.`expires_at` > utc_timestamp(6)));

CREATE OR REPLACE SQL SECURITY INVOKER VIEW live_compass_v2_activity AS select `compass`.`compass_v2_activity`.`source_id` AS `source_id`,`compass`.`compass_v2_activity`.`expires_at` AS `expires_at`,`compass`.`compass_v2_activity`.`docid` AS `docid`,`compass`.`compass_v2_activity`.`segment` AS `segment`,`compass`.`compass_v2_activity`.`kind` AS `kind`,`compass`.`compass_v2_activity`.`name` AS `name`,`compass`.`compass_v2_activity`.`rootkey` AS `rootkey`,`compass`.`compass_v2_activity`.`slicekey` AS `slicekey`,`compass`.`compass_v2_activity`.`stamp` AS `stamp`,`compass`.`compass_v2_activity`.`versionid` AS `versionid`,`compass`.`compass_v2_activity`.`bytecount` AS `bytecount`,`compass`.`compass_v2_activity`.`blobid` AS `blobid`,`compass`.`compass_v2_activity`.`parts` AS `parts`,`compass`.`compass_v2_activity`.`content` AS `content`,`compass`.`compass_v2_activity`.`eventday` AS `eventday`,`compass`.`compass_v2_activity`.`resourcekeys` AS `resourcekeys` from `compass`.`compass_v2_activity` where ((`compass`.`compass_v2_activity`.`expires_at` is null) or (`compass`.`compass_v2_activity`.`expires_at` > utc_timestamp(6)));

CREATE OR REPLACE SQL SECURITY INVOKER VIEW live_compass_v2_findings AS select `compass`.`compass_v2_findings`.`source_id` AS `source_id`,`compass`.`compass_v2_findings`.`expires_at` AS `expires_at`,`compass`.`compass_v2_findings`.`docid` AS `docid`,`compass`.`compass_v2_findings`.`segment` AS `segment`,`compass`.`compass_v2_findings`.`kind` AS `kind`,`compass`.`compass_v2_findings`.`name` AS `name`,`compass`.`compass_v2_findings`.`rootkey` AS `rootkey`,`compass`.`compass_v2_findings`.`slicekey` AS `slicekey`,`compass`.`compass_v2_findings`.`stamp` AS `stamp`,`compass`.`compass_v2_findings`.`versionid` AS `versionid`,`compass`.`compass_v2_findings`.`bytecount` AS `bytecount`,`compass`.`compass_v2_findings`.`blobid` AS `blobid`,`compass`.`compass_v2_findings`.`parts` AS `parts`,`compass`.`compass_v2_findings`.`content` AS `content`,`compass`.`compass_v2_findings`.`eventday` AS `eventday`,`compass`.`compass_v2_findings`.`resourcekeys` AS `resourcekeys` from `compass`.`compass_v2_findings` where ((`compass`.`compass_v2_findings`.`expires_at` is null) or (`compass`.`compass_v2_findings`.`expires_at` > utc_timestamp(6)));

CREATE OR REPLACE SQL SECURITY INVOKER VIEW live_compass_v2_history AS select `compass`.`compass_v2_history`.`source_id` AS `source_id`,`compass`.`compass_v2_history`.`expires_at` AS `expires_at`,`compass`.`compass_v2_history`.`docid` AS `docid`,`compass`.`compass_v2_history`.`segment` AS `segment`,`compass`.`compass_v2_history`.`kind` AS `kind`,`compass`.`compass_v2_history`.`name` AS `name`,`compass`.`compass_v2_history`.`rootkey` AS `rootkey`,`compass`.`compass_v2_history`.`slicekey` AS `slicekey`,`compass`.`compass_v2_history`.`stamp` AS `stamp`,`compass`.`compass_v2_history`.`versionid` AS `versionid`,`compass`.`compass_v2_history`.`bytecount` AS `bytecount`,`compass`.`compass_v2_history`.`blobid` AS `blobid`,`compass`.`compass_v2_history`.`parts` AS `parts`,`compass`.`compass_v2_history`.`content` AS `content`,`compass`.`compass_v2_history`.`eventday` AS `eventday`,`compass`.`compass_v2_history`.`resourcekeys` AS `resourcekeys` from `compass`.`compass_v2_history` where ((`compass`.`compass_v2_history`.`expires_at` is null) or (`compass`.`compass_v2_history`.`expires_at` > utc_timestamp(6)));

CREATE OR REPLACE SQL SECURITY INVOKER VIEW live_compass_v3_resource AS select `compass`.`compass_v3_resource`.`source_id` AS `source_id`,`compass`.`compass_v3_resource`.`expires_at` AS `expires_at`,`compass`.`compass_v3_resource`.`tid` AS `tid`,`compass`.`compass_v3_resource`.`rkey` AS `rkey`,`compass`.`compass_v3_resource`.`ocid` AS `ocid`,`compass`.`compass_v3_resource`.`rtype` AS `rtype`,`compass`.`compass_v3_resource`.`service` AS `service`,`compass`.`compass_v3_resource`.`region` AS `region`,`compass`.`compass_v3_resource`.`name` AS `name`,`compass`.`compass_v3_resource`.`cmp_key` AS `cmp_key`,`compass`.`compass_v3_resource`.`compartment_id` AS `compartment_id`,`compass`.`compass_v3_resource`.`compartment_path` AS `compartment_path`,`compass`.`compass_v3_resource`.`lifecycle` AS `lifecycle`,`compass`.`compass_v3_resource`.`first_seen` AS `first_seen`,`compass`.`compass_v3_resource`.`last_seen` AS `last_seen`,`compass`.`compass_v3_resource`.`deleted_at` AS `deleted_at`,`compass`.`compass_v3_resource`.`config_hash` AS `config_hash`,`compass`.`compass_v3_resource`.`config` AS `config`,`compass`.`compass_v3_resource`.`config_ref` AS `config_ref`,`compass`.`compass_v3_resource`.`facets` AS `facets` from `compass`.`compass_v3_resource` where ((`compass`.`compass_v3_resource`.`expires_at` is null) or (`compass`.`compass_v3_resource`.`expires_at` > utc_timestamp(6)));

CREATE OR REPLACE SQL SECURITY INVOKER VIEW live_compass_v3_resource_change AS select `compass`.`compass_v3_resource_change`.`source_id` AS `source_id`,`compass`.`compass_v3_resource_change`.`expires_at` AS `expires_at`,`compass`.`compass_v3_resource_change`.`tid` AS `tid`,`compass`.`compass_v3_resource_change`.`rkey` AS `rkey`,`compass`.`compass_v3_resource_change`.`rtime` AS `rtime`,`compass`.`compass_v3_resource_change`.`cid` AS `cid`,`compass`.`compass_v3_resource_change`.`changed_at` AS `changed_at`,`compass`.`compass_v3_resource_change`.`detected_at` AS `detected_at`,`compass`.`compass_v3_resource_change`.`seq` AS `seq`,`compass`.`compass_v3_resource_change`.`op` AS `op`,`compass`.`compass_v3_resource_change`.`paths` AS `paths`,`compass`.`compass_v3_resource_change`.`diff` AS `diff`,`compass`.`compass_v3_resource_change`.`diff_ref` AS `diff_ref`,`compass`.`compass_v3_resource_change`.`run_id` AS `run_id`,`compass`.`compass_v3_resource_change`.`actor` AS `actor`,`compass`.`compass_v3_resource_change`.`time_source` AS `time_source`,`compass`.`compass_v3_resource_change`.`record` AS `record`,`compass`.`compass_v3_resource_change`.`rtype` AS `rtype`,`compass`.`compass_v3_resource_change`.`service` AS `service`,`compass`.`compass_v3_resource_change`.`cmp_key` AS `cmp_key`,`compass`.`compass_v3_resource_change`.`facets` AS `facets` from `compass`.`compass_v3_resource_change` where ((`compass`.`compass_v3_resource_change`.`expires_at` is null) or (`compass`.`compass_v3_resource_change`.`expires_at` > utc_timestamp(6)));

CREATE OR REPLACE SQL SECURITY INVOKER VIEW live_compass_v3_resource_event AS select `compass`.`compass_v3_resource_event`.`source_id` AS `source_id`,`compass`.`compass_v3_resource_event`.`expires_at` AS `expires_at`,`compass`.`compass_v3_resource_event`.`tid` AS `tid`,`compass`.`compass_v3_resource_event`.`rkey` AS `rkey`,`compass`.`compass_v3_resource_event`.`rtime` AS `rtime`,`compass`.`compass_v3_resource_event`.`eid` AS `eid`,`compass`.`compass_v3_resource_event`.`event_time` AS `event_time`,`compass`.`compass_v3_resource_event`.`service` AS `service`,`compass`.`compass_v3_resource_event`.`operation` AS `operation`,`compass`.`compass_v3_resource_event`.`category` AS `category`,`compass`.`compass_v3_resource_event`.`actor_key` AS `actor_key`,`compass`.`compass_v3_resource_event`.`actor` AS `actor`,`compass`.`compass_v3_resource_event`.`cmp_key` AS `cmp_key`,`compass`.`compass_v3_resource_event`.`region` AS `region`,`compass`.`compass_v3_resource_event`.`request_id` AS `request_id`,`compass`.`compass_v3_resource_event`.`record` AS `record`,`compass`.`compass_v3_resource_event`.`facets` AS `facets` from `compass`.`compass_v3_resource_event` where ((`compass`.`compass_v3_resource_event`.`expires_at` is null) or (`compass`.`compass_v3_resource_event`.`expires_at` > utc_timestamp(6)));

CREATE OR REPLACE SQL SECURITY INVOKER VIEW live_compass_v3_resource_finding AS select `compass`.`compass_v3_resource_finding`.`source_id` AS `source_id`,`compass`.`compass_v3_resource_finding`.`expires_at` AS `expires_at`,`compass`.`compass_v3_resource_finding`.`tid` AS `tid`,`compass`.`compass_v3_resource_finding`.`rkey` AS `rkey`,`compass`.`compass_v3_resource_finding`.`fid` AS `fid`,`compass`.`compass_v3_resource_finding`.`fkey` AS `fkey`,`compass`.`compass_v3_resource_finding`.`rule_id` AS `rule_id`,`compass`.`compass_v3_resource_finding`.`rule_check` AS `rule_check`,`compass`.`compass_v3_resource_finding`.`cis_control` AS `cis_control`,`compass`.`compass_v3_resource_finding`.`cis_level` AS `cis_level`,`compass`.`compass_v3_resource_finding`.`status` AS `status`,`compass`.`compass_v3_resource_finding`.`severity` AS `severity`,`compass`.`compass_v3_resource_finding`.`sev_rank` AS `sev_rank`,`compass`.`compass_v3_resource_finding`.`state` AS `state`,`compass`.`compass_v3_resource_finding`.`first_seen` AS `first_seen`,`compass`.`compass_v3_resource_finding`.`last_seen` AS `last_seen`,`compass`.`compass_v3_resource_finding`.`resolved_at` AS `resolved_at`,`compass`.`compass_v3_resource_finding`.`last_run` AS `last_run`,`compass`.`compass_v3_resource_finding`.`segments` AS `segments`,`compass`.`compass_v3_resource_finding`.`rtype` AS `rtype`,`compass`.`compass_v3_resource_finding`.`service` AS `service`,`compass`.`compass_v3_resource_finding`.`region` AS `region`,`compass`.`compass_v3_resource_finding`.`cmp_key` AS `cmp_key`,`compass`.`compass_v3_resource_finding`.`message` AS `message`,`compass`.`compass_v3_resource_finding`.`summary` AS `summary`,`compass`.`compass_v3_resource_finding`.`facets` AS `facets` from `compass`.`compass_v3_resource_finding` where ((`compass`.`compass_v3_resource_finding`.`expires_at` is null) or (`compass`.`compass_v3_resource_finding`.`expires_at` > utc_timestamp(6)));

CREATE OR REPLACE SQL SECURITY INVOKER VIEW live_compass_v3_resource_finding_check AS select `compass`.`compass_v3_resource_finding_check`.`source_id` AS `source_id`,`compass`.`compass_v3_resource_finding_check`.`expires_at` AS `expires_at`,`compass`.`compass_v3_resource_finding_check`.`tid` AS `tid`,`compass`.`compass_v3_resource_finding_check`.`rkey` AS `rkey`,`compass`.`compass_v3_resource_finding_check`.`fid` AS `fid`,`compass`.`compass_v3_resource_finding_check`.`at` AS `at`,`compass`.`compass_v3_resource_finding_check`.`run_id` AS `run_id`,`compass`.`compass_v3_resource_finding_check`.`status` AS `status`,`compass`.`compass_v3_resource_finding_check`.`state` AS `state`,`compass`.`compass_v3_resource_finding_check`.`evidence_ref` AS `evidence_ref` from `compass`.`compass_v3_resource_finding_check` where ((`compass`.`compass_v3_resource_finding_check`.`expires_at` is null) or (`compass`.`compass_v3_resource_finding_check`.`expires_at` > utc_timestamp(6)));

CREATE OR REPLACE SQL SECURITY INVOKER VIEW live_compass_v3_rollup AS select `compass`.`compass_v3_rollup`.`source_id` AS `source_id`,`compass`.`compass_v3_rollup`.`expires_at` AS `expires_at`,`compass`.`compass_v3_rollup`.`tid` AS `tid`,`compass`.`compass_v3_rollup`.`day` AS `day`,`compass`.`compass_v3_rollup`.`dim` AS `dim`,`compass`.`compass_v3_rollup`.`counts` AS `counts`,`compass`.`compass_v3_rollup`.`updated` AS `updated` from `compass`.`compass_v3_rollup` where ((`compass`.`compass_v3_rollup`.`expires_at` is null) or (`compass`.`compass_v3_rollup`.`expires_at` > utc_timestamp(6)));

CREATE OR REPLACE SQL SECURITY INVOKER VIEW live_compass_v3_tenant AS select `compass`.`compass_v3_tenant`.`source_id` AS `source_id`,`compass`.`compass_v3_tenant`.`expires_at` AS `expires_at`,`compass`.`compass_v3_tenant`.`tid` AS `tid`,`compass`.`compass_v3_tenant`.`tenancy_ocid` AS `tenancy_ocid`,`compass`.`compass_v3_tenant`.`name` AS `name`,`compass`.`compass_v3_tenant`.`home_region` AS `home_region`,`compass`.`compass_v3_tenant`.`regions` AS `regions`,`compass`.`compass_v3_tenant`.`status` AS `status`,`compass`.`compass_v3_tenant`.`retention` AS `retention`,`compass`.`compass_v3_tenant`.`created` AS `created` from `compass`.`compass_v3_tenant` where ((`compass`.`compass_v3_tenant`.`expires_at` is null) or (`compass`.`compass_v3_tenant`.`expires_at` > utc_timestamp(6)));

CREATE OR REPLACE SQL SECURITY INVOKER VIEW live_compass_v3_tenant_admin_log AS select `compass`.`compass_v3_tenant_admin_log`.`source_id` AS `source_id`,`compass`.`compass_v3_tenant_admin_log`.`expires_at` AS `expires_at`,`compass`.`compass_v3_tenant_admin_log`.`tid` AS `tid`,`compass`.`compass_v3_tenant_admin_log`.`rtime` AS `rtime`,`compass`.`compass_v3_tenant_admin_log`.`id` AS `id`,`compass`.`compass_v3_tenant_admin_log`.`at` AS `at`,`compass`.`compass_v3_tenant_admin_log`.`actor` AS `actor`,`compass`.`compass_v3_tenant_admin_log`.`action` AS `action`,`compass`.`compass_v3_tenant_admin_log`.`target` AS `target`,`compass`.`compass_v3_tenant_admin_log`.`detail` AS `detail` from `compass`.`compass_v3_tenant_admin_log` where ((`compass`.`compass_v3_tenant_admin_log`.`expires_at` is null) or (`compass`.`compass_v3_tenant_admin_log`.`expires_at` > utc_timestamp(6)));

CREATE OR REPLACE SQL SECURITY INVOKER VIEW live_compass_v3_tenant_doc AS select `compass`.`compass_v3_tenant_doc`.`source_id` AS `source_id`,`compass`.`compass_v3_tenant_doc`.`expires_at` AS `expires_at`,`compass`.`compass_v3_tenant_doc`.`tid` AS `tid`,`compass`.`compass_v3_tenant_doc`.`name` AS `name`,`compass`.`compass_v3_tenant_doc`.`rev` AS `rev`,`compass`.`compass_v3_tenant_doc`.`saved` AS `saved`,`compass`.`compass_v3_tenant_doc`.`saved_by` AS `saved_by`,`compass`.`compass_v3_tenant_doc`.`body` AS `body`,`compass`.`compass_v3_tenant_doc`.`body_ref` AS `body_ref` from `compass`.`compass_v3_tenant_doc` where ((`compass`.`compass_v3_tenant_doc`.`expires_at` is null) or (`compass`.`compass_v3_tenant_doc`.`expires_at` > utc_timestamp(6)));

CREATE OR REPLACE SQL SECURITY INVOKER VIEW live_compass_v3_tenant_run AS select `compass`.`compass_v3_tenant_run`.`source_id` AS `source_id`,`compass`.`compass_v3_tenant_run`.`expires_at` AS `expires_at`,`compass`.`compass_v3_tenant_run`.`tid` AS `tid`,`compass`.`compass_v3_tenant_run`.`run_at` AS `run_at`,`compass`.`compass_v3_tenant_run`.`part` AS `part`,`compass`.`compass_v3_tenant_run`.`run_id` AS `run_id`,`compass`.`compass_v3_tenant_run`.`status` AS `status`,`compass`.`compass_v3_tenant_run`.`body` AS `body` from `compass`.`compass_v3_tenant_run` where ((`compass`.`compass_v3_tenant_run`.`expires_at` is null) or (`compass`.`compass_v3_tenant_run`.`expires_at` > utc_timestamp(6)));

CREATE OR REPLACE SQL SECURITY INVOKER VIEW finding_totals AS select `compass`.`live_compass_page_findings`.`source_id` AS `source_id`,`compass`.`live_compass_page_findings`.`tid` AS `tid`,`compass`.`live_compass_page_findings`.`status` AS `status`,`compass`.`live_compass_page_findings`.`severity` AS `severity`,count(0) AS `total` from `compass`.`live_compass_page_findings` group by `compass`.`live_compass_page_findings`.`source_id`,`compass`.`live_compass_page_findings`.`tid`,`compass`.`live_compass_page_findings`.`status`,`compass`.`live_compass_page_findings`.`severity`;

CREATE OR REPLACE SQL SECURITY INVOKER VIEW inventory_totals AS select `compass`.`live_compass_v3_resource`.`source_id` AS `source_id`,`compass`.`live_compass_v3_resource`.`tid` AS `tid`,`compass`.`live_compass_v3_resource`.`region` AS `region`,`compass`.`live_compass_v3_resource`.`service` AS `service`,`compass`.`live_compass_v3_resource`.`rtype` AS `rtype`,count(0) AS `total` from `compass`.`live_compass_v3_resource` where (`compass`.`live_compass_v3_resource`.`deleted_at` is null) group by `compass`.`live_compass_v3_resource`.`source_id`,`compass`.`live_compass_v3_resource`.`tid`,`compass`.`live_compass_v3_resource`.`region`,`compass`.`live_compass_v3_resource`.`service`,`compass`.`live_compass_v3_resource`.`rtype`;
