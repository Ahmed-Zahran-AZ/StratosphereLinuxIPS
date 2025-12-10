# SPDX-FileCopyrightText: 2021 Sebastian Garcia <sebastian.garcia@agents.fel.cvut.cz>
# SPDX-License-Identifier: AGPL-3.0-only

"""
Database Manager for Slips
"""

import os
import sys
import redis
import json
import time
from datetime import datetime
from typing import Dict, List, Tuple, Optional, Any, Union
import ipaddress
import threading

# Import RedisDB from the correct location
from slips_files.core.database.redis_db.database import RedisDB
from slips_files.core.database.sqlite_db.database import SQLiteDB


class DBManager:
    """
    Database Manager that handles both Redis and SQLite databases
    """

    def __init__(
        self,
        logger,
        output_dir: str,
        redis_port: int,
        config,
        main_pid: int,
        start_redis_server: bool = True,
        start_sqlite: bool = True,
        flush_db: bool = False,
    ):
        """
        Initialize the database manager
        """
        self.logger = logger
        self.output_dir = output_dir
        self.redis_port = redis_port
        self.config = config
        self.main_pid = main_pid
        self.flush_db = flush_db
        
        print(f"DBManager initializing with Redis port: {redis_port}")
        
        # Initialize Redis connection directly
        try:
            self.redis_client = redis.Redis(
                host='localhost',
                port=redis_port,
                decode_responses=True,
                socket_connect_timeout=5
            )
            # Test connection
            self.redis_client.ping()
            print(f"✓ Connected to Redis on port {redis_port}")
        except Exception as e:
            print(f"✗ Could not connect to Redis on port {redis_port}: {e}")
            self.redis_client = None
        
        # Initialize SQLite database
        if start_sqlite:
            try:
                self.sqlite_db = SQLiteDB(output_dir)
                print(f"✓ SQLite database initialized at {output_dir}")
            except Exception as e:
                print(f"✗ Could not initialize SQLite database: {e}")
                self.sqlite_db = None
        else:
            self.sqlite_db = None
    
    @property
    def sql(self):
        """
        Get the SQLite database instance
        """
        return self.sqlite_db
    
    @property
    def r(self):
        """
        Get the Redis client
        """
        return self.redis_client
    
    # Basic Redis operations
    def get(self, key):
        if self.redis_client:
            return self.redis_client.get(key)
        return None
    
    def hgetall(self, key):
        if self.redis_client:
            return self.redis_client.hgetall(key)
        return {}
    
    def keys(self, pattern):
        if self.redis_client:
            return self.redis_client.keys(pattern)
        return []
    
    def smembers(self, key):
        if self.redis_client:
            return self.redis_client.smembers(key)
        return set()
    
    def lrange(self, key, start, end):
        if self.redis_client:
            return self.redis_client.lrange(key, start, end)
        return []
    
    def zrange(self, key, start, end, withscores=False):
        if self.redis_client:
            return self.redis_client.zrange(key, start, end, withscores=withscores)
        return []
    
    # Web interface required methods
    def get_profiles(self) -> List[str]:
        """Get all profiles from Redis"""
        try:
            keys = self.keys('profile_*')
            profiles = []
            for key in keys:
                if 'timewindow' not in key:
                    profiles.append(key)
            print(f"Found {len(profiles)} profiles")
            return profiles
        except Exception as e:
            print(f"Error getting profiles: {e}")
            return []
    
    def get_profileid_twid_alerts(self, profileid: str, twid: str) -> Dict[str, Any]:
        """Get alerts for a profile and timewindow from Redis"""
        try:
            alerts_key = f'{profileid}_{twid}_alerts'
            alerts = self.get(alerts_key)
            if alerts:
                return json.loads(alerts)
            return {}
        except Exception as e:
            print(f"Error getting alerts: {e}")
            return {}
    
    def get_twid_evidence(self, profileid: str, twid: str) -> Dict[str, str]:
        """Get evidence for a profile and timewindow from Redis"""
        try:
            evidence_key = f'{profileid}_{twid}_evidence'
            return self.hgetall(evidence_key)
        except Exception as e:
            print(f"Error getting evidence: {e}")
            return {}
    
    def get_evidence_causing_alert(self, profileid: str, twid: str, alert_id: str) -> List[str]:
        """Get evidence IDs causing an alert from Redis"""
        try:
            alert_key = f'{profileid}_{twid}_alert_{alert_id}'
            evidence_ids = self.smembers(alert_key)
            return list(evidence_ids)
        except Exception as e:
            print(f"Error getting evidence causing alert: {e}")
            return []
    
    def get_evidence_by_id(self, profileid: str, twid: str, evidence_id: str) -> Dict[str, Any]:
        """Get evidence by ID from Redis"""
        try:
            evidence_key = f'{profileid}_{twid}_evidence_{evidence_id}'
            evidence = self.get(evidence_key)
            if evidence:
                return json.loads(evidence)
            return {}
        except Exception as e:
            print(f"Error getting evidence by ID: {e}")
            return {}
    
    def get_ip_info(self, ip: str) -> Dict[str, Any]:
        """Get IP information from Redis"""
        try:
            ip_info_key = f'IPsInfo:{ip}'
            return self.hgetall(ip_info_key)
        except Exception as e:
            print(f"Error getting IP info: {e}")
            return {}
    
    def get_tws_from_profile(self, profileid: str) -> List[Tuple[str, float]]:
        """Get timewindows from a profile from Redis"""
        try:
            tws_key = f'{profileid}_timewindows'
            tws = self.zrange(tws_key, 0, -1, withscores=True)
            return tws
        except Exception as e:
            print(f"Error getting timewindows: {e}")
            return []
    
    def get_intuples_from_profile_tw(self, profileid: str, twid: str) -> Optional[str]:
        """Get incoming tuples from Redis"""
        try:
            intuples_key = f'{profileid}_{twid}_intuples'
            return self.get(intuples_key)
        except Exception as e:
            print(f"Error getting intuples: {e}")
            return None
    
    def get_outtuples_from_profile_tw(self, profileid: str, twid: str) -> Optional[str]:
        """Get outgoing tuples from Redis"""
        try:
            outtuples_key = f'{profileid}_{twid}_outtuples'
            return self.get(outtuples_key)
        except Exception as e:
            print(f"Error getting outtuples: {e}")
            return None
    
    def get_profiled_tw_timeline(self, profileid: str, twid: str) -> List[str]:
        """Get timeline from Redis"""
        try:
            timeline_key = f'{profileid}_{twid}_timeline'
            return self.lrange(timeline_key, 0, -1)
        except Exception as e:
            print(f"Error getting timeline: {e}")
            return []
    
    def get_malicious_profiles(self) -> List[str]:
        """Get malicious profiles from Redis"""
        try:
            malicious_key = 'malicious_profiles'
            profiles = self.smembers(malicious_key)
            return list(profiles)
        except Exception as e:
            print(f"Error getting malicious profiles: {e}")
            return []
    
    def get_analysis_info(self) -> Dict[str, Any]:
        """Get analysis information from Redis"""
        try:
            info_key = 'analysis_info'
            info = self.hgetall(info_key)
            if not info:
                # Return default info
                info = {
                    'name': 'Unknown analysis',
                    'analysis_start': '1970-01-01 00:00:00',
                    'analysis_end': '1970-01-01 00:00:00'
                }
            return info
        except Exception as e:
            print(f"Error getting analysis info: {e}")
            return {'name': 'Error', 'analysis_start': '', 'analysis_end': ''}
    
    def get_number_of_alerts_so_far(self) -> int:
        """Get number of alerts from Redis"""
        try:
            alerts_key = 'total_alerts'
            count = self.get(alerts_key)
            return int(count) if count else 0
        except Exception as e:
            print(f"Error getting alert count: {e}")
            return 0
    
    def get_blocked_profiles_and_timewindows(self) -> Dict[str, List[str]]:
        """Get blocked profiles and timewindows from Redis"""
        try:
            blocked_key = 'blocked_profiles_tws'
            blocked = self.hgetall(blocked_key)
            result = {}
            for profile, tws_json in blocked.items():
                try:
                    tws = json.loads(tws_json)
                    result[profile] = tws
                except:
                    result[profile] = []
            return result
        except Exception as e:
            print(f"Error getting blocked profiles: {e}")
            return {}
    
    def get_all_flows_in_profileid_twid(self, profileid: str, twid: str) -> Dict[str, Any]:
        """
        Get all flows for a profile and timewindow
        This method is kept for backward compatibility
        """
        try:
            # Try SQLite first
            if self.sqlite_db:
                flows = self.sqlite_db.get_flows_for_profile_tw(profileid, twid)
                if flows:
                    # Convert to the format expected by the web interface
                    result = {}
                    for i, flow in enumerate(flows):
                        result[str(i)] = json.dumps(flow)
                    return result
            
            # Fall back to Redis
            flows_key = f'{profileid}_{twid}_flows'
            flows = self.hgetall(flows_key)
            return flows if flows else {}
        except Exception as e:
            print(f"Error getting flows: {e}")
            return {}
    
    # SQLite Database Methods (for web interface)
    # ------------------------------------------
    
    def get_flows_from_sqlite(self, profileid: str, timewindow: str) -> List[Dict[str, Any]]:
        """
        Get flows from SQLite database for a given profile and timewindow
        This is used by the web interface Flows button
        """
        if self.sqlite_db:
            try:
                return self.sqlite_db.get_flows_for_profile_tw(profileid, timewindow)
            except Exception as e:
                print(f"Error getting flows from SQLite: {e}")
                return []
        return []
    
    def get_flows_from_sqlite_by_profile(self, profileid: str) -> List[Dict[str, Any]]:
        """
        Get all flows for a given profile from SQLite database
        """
        if self.sqlite_db:
            try:
                return self.sqlite_db.get_flows_for_profile(profileid)
            except Exception as e:
                print(f"Error getting flows by profile from SQLite: {e}")
                return []
        return []
    
    def get_flow_count_from_sqlite(self, profileid: str = None, twid: str = None) -> int:
        """
        Get count of flows from SQLite
        """
        if self.sqlite_db:
            try:
                return self.sqlite_db.get_flow_count(profileid, twid)
            except Exception as e:
                print(f"Error getting flow count from SQLite: {e}")
                return 0
        return 0
    
    def get_profiles_from_sqlite(self) -> List[str]:
        """
        Get all profile IDs from SQLite database
        """
        if self.sqlite_db:
            try:
                return self.sqlite_db.get_profiles()
            except Exception as e:
                print(f"Error getting profiles from SQLite: {e}")
                return []
        return []
    
    def get_profile_info_from_sqlite(self, profileid: str) -> Dict[str, Any]:
        """
        Get information about a specific profile from SQLite
        """
        if self.sqlite_db:
            try:
                return self.sqlite_db.get_profile_info(profileid)
            except Exception as e:
                print(f"Error getting profile info from SQLite: {e}")
                return {}
        return {}
    
    def get_alerts_from_sqlite(self, profileid: str, twid: str) -> List[Dict[str, Any]]:
        """
        Get alerts for a specific profile and timewindow from SQLite
        """
        if self.sqlite_db:
            try:
                return self.sqlite_db.get_alerts_for_profile_tw(profileid, twid)
            except Exception as e:
                print(f"Error getting alerts from SQLite: {e}")
                return []
        return []
    
    def get_evidence_from_sqlite(self, profileid: str, twid: str) -> List[Dict[str, Any]]:
        """
        Get evidence for a specific profile and timewindow from SQLite
        """
        if self.sqlite_db:
            try:
                return self.sqlite_db.get_evidence_for_profile_tw(profileid, twid)
            except Exception as e:
                print(f"Error getting evidence from SQLite: {e}")
                return []
        return []
    
    def close(self):
        """Close all database connections"""
        if hasattr(self, 'redis_client') and self.redis_client:
            try:
                self.redis_client.close()
            except:
                pass
        
        if hasattr(self, 'sqlite_db') and self.sqlite_db:
            try:
                self.sqlite_db.close()
            except:
                pass
    
    def __del__(self):
        """Destructor to ensure databases are closed"""
        self.close()
