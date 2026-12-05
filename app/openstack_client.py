"""
OpenStack SDK Client — Otomatisasi Neutron Security Groups
Fungsi: auto-block IP penyerang & update aturan micro-segmentation.
Penulis: Ahdi Tri Julianto
"""

import logging
import ipaddress
import json
import os
import openstack
from datetime import datetime
from uuid import uuid4

logger = logging.getLogger(__name__)

class OpenStackClient:
    def __init__(self, auth_url: str, username: str, password: str,
                 project_name: str, user_domain_name: str = "Default",
                 project_domain_name: str = "Default"):
        self.auth_url            = auth_url
        self.username            = username
        self.password            = password
        self.project_name        = project_name
        self.user_domain_name    = user_domain_name
        self.project_domain_name = project_domain_name
        self.conn                = None
        self._connect()

        # Restore data is held in memory; persistent recovery needs a state store.
        self.blocked_rules: dict = {}

    def _connect(self):
        try:
            self.conn = openstack.connect(
                auth_url            = self.auth_url,
                username            = self.username,
                password            = self.password,
                project_name        = self.project_name,
                user_domain_name    = self.user_domain_name,
                project_domain_name = self.project_domain_name,
            )
            list(self.conn.identity.projects())
            logger.info("✅ OpenStack terhubung.")
        except Exception as e:
            logger.error(f"❌ Gagal koneksi OpenStack: {e}")
            self.conn = None

    def is_connected(self) -> bool:
        return self.conn is not None

    # ─── SECURITY GROUP ────────────────────────────────────────────────────────

    def list_security_groups(self) -> list:
        if not self.is_connected():
            return []
        try:
            return [
                {
                    "id":          sg.id,
                    "name":        sg.name,
                    "description": sg.description,
                    "rules_count": len(sg.security_group_rules or []),
                }
                for sg in self.conn.network.security_groups()
            ]
        except Exception as e:
            logger.error(f"list_security_groups error: {e}")
            return []

    def get_security_group_rules(self, sg_id: str) -> list | None:
        if not self.is_connected():
            return None
        try:
            sg = self.conn.network.get_security_group(sg_id)
            return sg.security_group_rules or []
        except Exception as e:
            logger.error(f"get_security_group_rules error: {e}")
            return None

    @staticmethod
    def _server_security_group_names(server) -> list[str]:
        names = []
        for security_group in server.security_groups or []:
            name = security_group.get("name") if isinstance(security_group, dict) else None
            if name and name not in names:
                names.append(name)
        return names

    @staticmethod
    def _server_ips(server) -> set[str]:
        addresses = set()
        for network_addresses in (server.addresses or {}).values():
            for address in network_addresses:
                value = address.get("addr")
                if not value:
                    continue
                try:
                    addresses.add(str(ipaddress.ip_address(value)))
                except ValueError:
                    logger.warning("OpenStack mengembalikan IP instance tidak valid: %s", value)
        return addresses

    def _find_server_by_ip(self, ip: str):
        try:
            normalized_ip = str(ipaddress.ip_address(ip))
        except ValueError:
            logger.warning("Alamat IP tidak valid untuk pencarian instance: %s", ip)
            return None

        matches = [
            server
            for server in self.conn.compute.servers(details=True)
            if normalized_ip in self._server_ips(server)
        ]
        if len(matches) != 1:
            logger.warning(
                "IP %s cocok dengan %d instance; operasi membutuhkan tepat satu target.",
                normalized_ip,
                len(matches),
            )
            return None
        return matches[0]

    def _find_or_create_security_group(self, name: str, description: str):
        for security_group in self.conn.network.security_groups():
            if security_group.name == name:
                if not (security_group.description or "").startswith("Managed by ZTA:"):
                    raise RuntimeError(
                        f"Security Group '{name}' sudah ada tetapi bukan milik aplikasi ZTA."
                    )
                return security_group
        return self.conn.network.create_security_group(
            name=name,
            description=f"Managed by ZTA: {description}",
        )

    def _replace_security_group_rules(
        self,
        security_group,
        rules: list[dict],
    ) -> None:
        existing_rules = self.get_security_group_rules(security_group.id)
        if existing_rules is None:
            raise RuntimeError(
                f"Gagal membaca rules Security Group '{security_group.name}'."
            )
        for rule in existing_rules:
            self.conn.network.delete_security_group_rule(rule["id"])
        for rule in rules:
            self.conn.network.create_security_group_rule(
                security_group_id=security_group.id,
                **rule,
            )

    def _delete_managed_group_if_unused(self, name: str) -> bool:
        try:
            attached_names = {
                group_name
                for server in self.conn.compute.servers(details=True)
                for group_name in self._server_security_group_names(server)
            }
            if name in attached_names:
                return False

            group = next(
                (
                    item for item in self.conn.network.security_groups()
                    if item.name == name
                ),
                None,
            )
            if group is None:
                return True
            if not (group.description or "").startswith("Managed by ZTA:"):
                return False

            rules = self.get_security_group_rules(group.id)
            if rules is None:
                return False
            for rule in rules:
                self.conn.network.delete_security_group_rule(rule["id"])
            self.conn.network.delete_security_group(group)
            return True
        except Exception:
            logger.exception("Gagal membersihkan Security Group ZTA %s", name)
            return False

    @staticmethod
    def _role_for_server(server, role_config: dict) -> str:
        role = role_config.get(server.id, role_config.get(server.name, "workload"))
        if role not in {"web", "database", "workload"}:
            raise ValueError(
                f"Role untuk instance '{server.name}' harus web, database, atau workload."
            )
        return role

    @staticmethod
    def _load_role_config() -> dict:
        raw_config = os.getenv("ZTA_INSTANCE_ROLES", "{}")
        try:
            role_config = json.loads(raw_config)
        except json.JSONDecodeError as error:
            raise ValueError("ZTA_INSTANCE_ROLES harus berupa JSON object yang valid.") from error
        if not isinstance(role_config, dict):
            raise ValueError("ZTA_INSTANCE_ROLES harus berupa JSON object.")
        return role_config

    @staticmethod
    def _load_egress_rules() -> list[dict]:
        raw_rules = os.getenv("ZTA_EGRESS_RULES", "[]")
        try:
            rules = json.loads(raw_rules)
        except json.JSONDecodeError as error:
            raise ValueError("ZTA_EGRESS_RULES harus berupa JSON array yang valid.") from error
        if not isinstance(rules, list):
            raise ValueError("ZTA_EGRESS_RULES harus berupa JSON array.")

        validated_rules = []
        for rule in rules:
            if not isinstance(rule, dict):
                raise ValueError("Setiap aturan ZTA_EGRESS_RULES harus berupa object.")
            protocol = rule.get("protocol")
            if protocol not in {"tcp", "udp", "icmp"}:
                raise ValueError("Protocol egress harus tcp, udp, atau icmp.")
            payload = {
                "direction": "egress",
                "ethertype": rule.get("ethertype", "IPv4"),
                "protocol": protocol,
            }
            if rule.get("remote_ip_prefix"):
                network = ipaddress.ip_network(rule["remote_ip_prefix"], strict=False)
                payload["remote_ip_prefix"] = str(network)
                payload["ethertype"] = "IPv6" if network.version == 6 else "IPv4"
            elif rule.get("remote_group_id"):
                payload["remote_group_id"] = rule["remote_group_id"]
            else:
                raise ValueError(
                    "Setiap egress rule harus memiliki remote_ip_prefix atau remote_group_id."
                )
            if protocol in {"tcp", "udp"}:
                port_min = rule.get("port_range_min")
                port_max = rule.get("port_range_max", port_min)
                if (
                    not isinstance(port_min, int)
                    or not isinstance(port_max, int)
                    or not 1 <= port_min <= port_max <= 65535
                ):
                    raise ValueError("Rentang port egress harus valid (1-65535).")
                payload["port_range_min"] = port_min
                payload["port_range_max"] = port_max
            validated_rules.append(payload)
        return validated_rules

    # ─── AUTO-BLOCK IP PENYERANG ───────────────────────────────────────────────

    def block_ip(self, ip: str, reason: str = "") -> bool:
        """
        Isolasi satu instance berdasarkan IP yang saat ini tercatat di OpenStack.
        Security Group dilepas dari instance tersebut saja, bukan diubah secara
        global, agar VM lain yang berbagi Security Group tidak ikut terdampak.
        """
        if not self.is_connected():
            logger.warning(f"OpenStack tidak terhubung. Skip block {ip}")
            return False

        if ip in self.blocked_rules:
            logger.info("IP %s sudah memiliki aturan isolasi aktif.", ip)
            return True

        try:
            server = self._find_server_by_ip(ip)
            if server is None:
                return False

            original_groups = self._server_security_group_names(server)
            quarantine_name = f"zta-quarantine-{server.id[:8]}"
            quarantine_group = self._find_or_create_security_group(
                quarantine_name,
                f"quarantine for instance {server.id}",
            )
            self._replace_security_group_rules(quarantine_group, [])

            if quarantine_name in original_groups:
                logger.error(
                    "Instance %s sudah memakai quarantine SG tetapi state restore tidak tersedia.",
                    server.id,
                )
                return False

            self.conn.compute.add_security_group_to_server(server.id, quarantine_group)
            removed_groups = []
            try:
                for group_name in original_groups:
                    self.conn.compute.remove_security_group_from_server(
                        server.id,
                        group_name,
                    )
                    removed_groups.append(group_name)
            except Exception:
                logger.exception(
                    "Gagal melepas Security Group instance %s; mencoba rollback.",
                    server.id,
                )
                rollback_failed = []
                for group_name in removed_groups:
                    try:
                        self.conn.compute.add_security_group_to_server(
                            server.id,
                            group_name,
                        )
                    except Exception:
                        logger.exception(
                            "Rollback gagal menambahkan kembali Security Group %s ke %s",
                            group_name,
                            server.id,
                        )
                        rollback_failed.append(group_name)
                if not rollback_failed:
                    try:
                        self.conn.compute.remove_security_group_from_server(
                            server.id,
                            quarantine_group,
                        )
                    except Exception:
                        logger.exception(
                            "Rollback gagal melepas quarantine SG dari %s",
                            server.id,
                        )
                        rollback_failed.append(quarantine_name)
                if rollback_failed:
                    self.blocked_rules[ip] = {
                        "server_id": server.id,
                        "server_name": server.name,
                        "original_groups": original_groups,
                        "quarantine_group": quarantine_name,
                        "reason": reason,
                        "time": datetime.now().isoformat(),
                    }
                    logger.critical(
                        "Rollback isolasi instance %s tidak lengkap: %s",
                        server.id,
                        rollback_failed,
                    )
                return False

            self.blocked_rules[ip] = {
                "server_id": server.id,
                "server_name": server.name,
                "original_groups": original_groups,
                "quarantine_group": quarantine_name,
                "reason": reason,
                "time": datetime.now().isoformat(),
            }
            logger.warning(
                "[OpenStack] Instance %s (%s) berhasil diisolasi. "
                "Security Groups sebelumnya: %s. Alasan: %s",
                ip,
                server.name,
                original_groups,
                reason,
            )
            return True

        except Exception:
            logger.exception("block_ip error untuk %s", ip)
            return False

    def unblock_ip(self, ip: str) -> bool:
        """
        Kembalikan Security Groups sebelumnya ke instance yang diisolasi.
        """
        if not self.is_connected():
            return False

        if ip not in self.blocked_rules:
            logger.warning(f"IP {ip} tidak ada di blocked_rules, skip unblock.")
            return False

        try:
            block_info = self.blocked_rules[ip]
            server_id = block_info["server_id"]
            current_server = self.conn.compute.get_server(server_id)
            current_groups = self._server_security_group_names(current_server)
            original_groups = block_info["original_groups"]
            quarantine_group = block_info["quarantine_group"]

            for group_name in original_groups:
                if group_name not in current_groups:
                    self.conn.compute.add_security_group_to_server(
                        server_id,
                        group_name,
                    )
            if quarantine_group in current_groups:
                self.conn.compute.remove_security_group_from_server(
                    server_id,
                    quarantine_group,
                )

            self.blocked_rules.pop(ip, None)
            logger.info(
                "[OpenStack] Isolasi %s dibatalkan; Security Groups dipulihkan: %s.",
                ip,
                original_groups,
            )
            self._delete_managed_group_if_unused(quarantine_group)
            return True

        except Exception:
            logger.exception("unblock_ip error untuk %s", ip)
            return False

    # ─── INSTANCE MONITORING ───────────────────────────────────────────────────

    def list_instances(self) -> list:
        if not self.is_connected():
            return []
        try:
            instances = []
            for server in self.conn.compute.servers(details=True):
                all_ips = sorted(self._server_ips(server))
                security_groups = self._server_security_group_names(server)

                instances.append({
                    "id":              server.id,
                    "name":            server.name,
                    "status":          server.status,
                    "ips":             all_ips,
                    "security_groups": security_groups,
                    "created":         server.created_at,
                    "flavor":          (server.flavor or {}).get("original_name", ""),
                })
            return instances
        except Exception as e:
            logger.error(f"list_instances error: {e}")
            return []

    def get_network_topology(self) -> dict:
        if not self.is_connected():
            return {}
        try:
            networks = [
                {"id": n.id, "name": n.name, "status": n.status}
                for n in self.conn.network.networks()
            ]
            subnets = [
                {"id": s.id, "name": s.name, "cidr": s.cidr,
                 "network_id": s.network_id}
                for s in self.conn.network.subnets()
            ]
            return {"networks": networks, "subnets": subnets}
        except Exception as e:
            logger.error(f"get_network_topology error: {e}")
            return {}

    # ─── ZTA LEAST-PRIVILEGE POLICY ───────────────────────────────────────────

    def apply_least_privilege_policy(self) -> dict:
        """
        Terapkan Security Group khusus ke seluruh instance proyek.

        Role dibaca dari ZTA_INSTANCE_ROLES (mapping nama/ID instance ke
        web/database/workload). Semua instance tanpa role eksplisit default
        ke workload (SSH admin saja). Egress default-deny dan hanya dibuka
        melalui ZTA_EGRESS_RULES.
        """
        if not self.is_connected():
            return {"success": False, "message": "OpenStack tidak terhubung"}

        try:
            admin_cidr = os.getenv("ZTA_ADMIN_CIDR", "").strip()
            if not admin_cidr:
                return {
                    "success": False,
                    "message": "Atur ZTA_ADMIN_CIDR sebelum menerapkan policy.",
                }
            admin_network = ipaddress.ip_network(admin_cidr, strict=False)
            role_config = self._load_role_config()
            egress_rules = self._load_egress_rules()
            servers = list(self.conn.compute.servers(details=True))
            if not servers:
                return {
                    "success": True,
                    "instances_found": 0,
                    "instances_applied": 0,
                    "message": "Tidak ada instance untuk dilindungi.",
                }

            server_roles = {
                server.id: self._role_for_server(server, role_config)
                for server in servers
            }
            database_port = os.getenv("ZTA_DATABASE_PORT", "").strip()
            if any(role == "database" for role in server_roles.values()):
                if not database_port.isdigit() or not 1 <= int(database_port) <= 65535:
                    return {
                        "success": False,
                        "message": (
                            "Role database terdeteksi; atur ZTA_DATABASE_PORT "
                            "agar akses aplikasi ke database tidak terputus."
                        ),
                    }
                if not any(role == "web" for role in server_roles.values()):
                    return {
                        "success": False,
                        "message": (
                            "Role database memerlukan minimal satu instance role "
                            "web untuk menjadi sumber koneksi yang diizinkan."
                        ),
                    }

            generation = uuid4().hex[:6]
            policy_groups = {}
            skipped = []

            # Buat dan konfigurasi seluruh policy SG sebelum mengubah instance.
            for server in servers:
                current_names = self._server_security_group_names(server)
                if any(name.startswith("zta-quarantine-") for name in current_names):
                    skipped.append({
                        "id": server.id,
                        "name": server.name,
                        "reason": "Instance sedang dikarantina; isolasi dipertahankan.",
                    })
                    continue

                suffix = server.id.replace("-", "")[:10]
                policy_name = f"zta-policy-{suffix}-{generation}"
                group = self._find_or_create_security_group(
                    policy_name,
                    f"policy for instance {server.id}",
                )
                self._replace_security_group_rules(group, [])
                policy_groups[server.id] = {
                    "group": group,
                    "server": server,
                    "role": server_roles[server.id],
                    "previous_groups": current_names,
                }

            web_group_ids = [
                item["group"].id
                for item in policy_groups.values()
                if item["role"] == "web"
            ]
            web_public = os.getenv("ZTA_WEB_PUBLIC", "true").lower() not in {
                "0", "false", "no",
            }
            web_cidrs = []
            if not web_public:
                raw_web_cidrs = os.getenv("ZTA_WEB_CIDRS", "[]")
                parsed_web_cidrs = json.loads(raw_web_cidrs)
                if not isinstance(parsed_web_cidrs, list):
                    raise ValueError("ZTA_WEB_CIDRS harus berupa JSON array.")
                web_cidrs = [
                    str(ipaddress.ip_network(cidr, strict=False))
                    for cidr in parsed_web_cidrs
                ]

            for instance_id, item in policy_groups.items():
                role = item["role"]
                rules = [{
                    "direction": "ingress",
                    "ethertype": "IPv6" if admin_network.version == 6 else "IPv4",
                    "protocol": "tcp",
                    "port_range_min": 22,
                    "port_range_max": 22,
                    "remote_ip_prefix": str(admin_network),
                }]
                if role == "web":
                    sources = ["0.0.0.0/0", "::/0"] if web_public else web_cidrs
                    for source in sources:
                        network = ipaddress.ip_network(source)
                        for port in (80, 443):
                            rules.append({
                                "direction": "ingress",
                                "ethertype": "IPv6" if network.version == 6 else "IPv4",
                                "protocol": "tcp",
                                "port_range_min": port,
                                "port_range_max": port,
                                "remote_ip_prefix": str(network),
                            })
                elif role == "database":
                    for web_group_id in web_group_ids:
                        rules.append({
                            "direction": "ingress",
                            "ethertype": "IPv4",
                            "protocol": "tcp",
                            "port_range_min": int(database_port),
                            "port_range_max": int(database_port),
                            "remote_group_id": web_group_id,
                        })
                rules.extend(egress_rules)
                item["rules_applied"] = len(rules)
                self._replace_security_group_rules(item["group"], rules)

            changed_instances = []
            failures = []
            for instance_id, item in policy_groups.items():
                server = item["server"]
                new_group = item["group"]
                previous_groups = item["previous_groups"]
                removed_groups = []
                policy_attached = False
                try:
                    self.conn.compute.add_security_group_to_server(
                        instance_id,
                        new_group,
                    )
                    policy_attached = True
                    for group_name in previous_groups:
                        self.conn.compute.remove_security_group_from_server(
                            instance_id,
                            group_name,
                        )
                        removed_groups.append(group_name)
                    changed_instances.append(item)
                except Exception:
                    logger.exception(
                        "Penerapan ZTA gagal untuk instance %s; rollback dimulai.",
                        instance_id,
                    )
                    rollback_failures = []
                    for group_name in removed_groups:
                        try:
                            self.conn.compute.add_security_group_to_server(
                                instance_id,
                                group_name,
                            )
                        except Exception:
                            rollback_failures.append(group_name)
                            logger.exception(
                                "Rollback gagal memulihkan SG %s ke instance %s",
                                group_name,
                                instance_id,
                            )
                    if policy_attached:
                        try:
                            self.conn.compute.remove_security_group_from_server(
                                instance_id,
                                new_group,
                            )
                        except Exception:
                            rollback_failures.append(new_group.name)
                            logger.exception(
                                "Rollback gagal melepas policy SG dari instance %s",
                                instance_id,
                            )
                    failures.append({
                        "id": instance_id,
                        "name": server.name,
                        "reason": "Gagal mengubah Security Group instance.",
                        "rollback_failures": rollback_failures,
                    })
                    break

            if failures:
                for item in reversed(changed_instances):
                    instance_id = item["server"].id
                    rollback_failures = []
                    for group_name in item["previous_groups"]:
                        try:
                            self.conn.compute.add_security_group_to_server(
                                instance_id,
                                group_name,
                            )
                        except Exception:
                            rollback_failures.append(group_name)
                            logger.exception(
                                "Rollback gagal memulihkan SG %s ke instance %s",
                                group_name,
                                instance_id,
                            )
                    try:
                        self.conn.compute.remove_security_group_from_server(
                            instance_id,
                            item["group"],
                        )
                    except Exception:
                        rollback_failures.append(item["group"].name)
                        logger.exception(
                            "Rollback gagal melepas policy SG dari instance %s",
                            instance_id,
                        )
                    if rollback_failures:
                        failures.append({
                            "id": instance_id,
                            "name": item["server"].name,
                            "reason": "Rollback policy tidak lengkap.",
                            "rollback_failures": rollback_failures,
                        })
                return {
                    "success": False,
                    "instances_found": len(servers),
                    "instances_applied": 0,
                    "failed_instances": failures,
                    "skipped_instances": skipped,
                    "message": (
                        "Penerapan policy gagal. Periksa hasil rollback dan "
                        "log sebelum mengulang."
                    ),
                }

            for ip, blocked in list(self.blocked_rules.items()):
                if any(blocked["server_id"] == server_id for server_id in policy_groups):
                    self.blocked_rules.pop(ip, None)

            old_policy_groups = {
                group_name
                for item in policy_groups.values()
                for group_name in item["previous_groups"]
                if group_name.startswith("zta-policy-")
            }
            for group_name in old_policy_groups:
                self._delete_managed_group_if_unused(group_name)

            return {
                "success": True,
                "instances_found": len(servers),
                "instances_applied": len(policy_groups),
                "instances_skipped": skipped,
                "rules_applied_per_instance": {
                    server_id: item["rules_applied"]
                    for server_id, item in policy_groups.items()
                },
                "message": (
                    "Policy diterapkan ke seluruh instance yang tidak sedang "
                    "dikarantina."
                ),
            }

        except Exception:
            logger.exception("apply_least_privilege_policy error")
            return {
                "success": False,
                "message": "Kebijakan gagal diterapkan. Periksa log aplikasi.",
            }


# ─── FACTORY FUNCTION ──────────────────────────────────────────────────────────

def create_client_from_config(config: dict) -> OpenStackClient | None:
    try:
        return OpenStackClient(
            auth_url            = config["auth_url"],
            username            = config["username"],
            password            = config["password"],
            project_name        = config["project_name"],
            user_domain_name    = config.get("user_domain_name", "Default"),
            project_domain_name = config.get("project_domain_name", "Default"),
        )
    except Exception as e:
        logger.error(f"create_client_from_config error: {e}")
        return None
