# SPDX-FileCopyrightText: 2021 Sebastian Garcia <sebastian.garcia@agents.fel.cvut.cz>
# SPDX-License-Identifier: AGPL-3.0-only

"""
SQLite database module for Slips
"""

import sqlite3
import json
import os
from pathlib import Path
import threading
from datetime import datetime
from typing import Dict, List, Tuple, Optional, Any
import time


class SQLiteDB:
    """SQLite database handler for Slips"""

    def __init__(self, output_dir: str):
        """
        Initialize SQLite database
        :param output_dir: Output directory for database file
        """
        self.output_dir = output_dir
        self.db_path = os.path.join(output_dir, 'slips.sqlite')
        self.lock = threading.RLock()
        
        # Create output directory if it doesn't exist
        Path(output_dir).mkdir(parents=True, exist_ok=True)
        
        # Initialize database
        self.init_database()
    
    def init_database(self):
        """Initialize SQLite database with required tables"""
        with self.lock:
            self.con = sqlite3.connect(
                self.db_path,
                check_same_thread=False,
                timeout=30
            )
            self.con.row_factory = sqlite3.Row
            self.create_tables()
    
    def create_tables(self):
        """Create all necessary tables if they don't exist"""
        cursor = self.con.cursor()
        
        # Create flows table
        cursor.execute('''
        CREATE TABLE IF NOT EXISTS flows (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            profileid TEXT NOT NULL,
            twid TEXT NOT NULL,
            ts REAL NOT NULL,
            dur REAL NOT NULL,
            saddr TEXT NOT NULL,
            sport TEXT NOT NULL,
            daddr TEXT NOT NULL,
            dport TEXT NOT NULL,
            proto TEXT NOT NULL,
            state TEXT,
            pkts INTEGER,
            allbytes INTEGER,
            spkts INTEGER,
            sbytes INTEGER,
            appproto TEXT,
            type_ TEXT,
            dir_ TEXT,
            uid TEXT,
            confidence REAL DEFAULT 0.0,
            threat_level TEXT DEFAULT 'low',
            tag TEXT,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
        ''')
        
        # Create indexes for better performance
        cursor.execute('''
        CREATE INDEX IF NOT EXISTS idx_flows_profileid_twid 
        ON flows (profileid, twid)
        ''')
        
        cursor.execute('''
        CREATE INDEX IF NOT EXISTS idx_flows_ts 
        ON flows (ts)
        ''')
        
        cursor.execute('''
        CREATE INDEX IF NOT EXISTS idx_flows_saddr_daddr 
        ON flows (saddr, daddr)
        ''')
        
        # Create profiles table
        cursor.execute('''
        CREATE TABLE IF NOT EXISTS profiles (
            profileid TEXT PRIMARY KEY,
            ip TEXT NOT NULL,
            start_time REAL,
            end_time REAL,
            total_flows INTEGER DEFAULT 0,
            total_alerts INTEGER DEFAULT 0,
            threat_level TEXT DEFAULT 'low',
            tags TEXT,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
        ''')
        
        # Create alerts table
        cursor.execute('''
        CREATE TABLE IF NOT EXISTS alerts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            profileid TEXT NOT NULL,
            twid TEXT NOT NULL,
            alert_id TEXT NOT NULL,
            timestamp REAL NOT NULL,
            evidence_id TEXT NOT NULL,
            threat_level TEXT NOT NULL,
            confidence REAL NOT NULL,
            category TEXT NOT NULL,
            description TEXT,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (profileid) REFERENCES profiles (profileid)
        )
        ''')
        
        # Create evidence table
        cursor.execute('''
        CREATE TABLE IF NOT EXISTS evidence (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            profileid TEXT NOT NULL,
            twid TEXT NOT NULL,
            evidence_id TEXT NOT NULL,
            timestamp REAL NOT NULL,
            attacker TEXT,
            victim TEXT,
            description TEXT,
            threat_level TEXT NOT NULL,
            confidence REAL NOT NULL,
            category TEXT NOT NULL,
            tags TEXT,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
        ''')
        
        self.con.commit()
    
    def add_flow(self, flow_data: Dict[str, Any]):
        """
        Add a flow to the database
        :param flow_data: Dictionary containing flow information
        """
        with self.lock:
            cursor = self.con.cursor()
            
            # Extract flow data
            profileid = flow_data.get('profileid', '')
            twid = flow_data.get('twid', '')
            
            if not profileid or not twid:
                return False
            
            try:
                cursor.execute('''
                INSERT INTO flows (
                    profileid, twid, ts, dur, saddr, sport, daddr, dport,
                    proto, state, pkts, allbytes, spkts, sbytes, appproto,
                    type_, dir_, uid, confidence, threat_level, tag
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ''', (
                    profileid,
                    twid,
                    flow_data.get('ts', 0.0),
                    flow_data.get('dur', 0.0),
                    flow_data.get('saddr', ''),
                    flow_data.get('sport', ''),
                    flow_data.get('daddr', ''),
                    flow_data.get('dport', ''),
                    flow_data.get('proto', ''),
                    flow_data.get('state', ''),
                    flow_data.get('pkts', 0),
                    flow_data.get('allbytes', 0),
                    flow_data.get('spkts', 0),
                    flow_data.get('sbytes', 0),
                    flow_data.get('appproto', ''),
                    flow_data.get('type_', ''),
                    flow_data.get('dir_', ''),
                    flow_data.get('uid', ''),
                    flow_data.get('confidence', 0.0),
                    flow_data.get('threat_level', 'low'),
                    flow_data.get('tag', '')
                ))
                
                # Update profile statistics
                cursor.execute('''
                INSERT OR REPLACE INTO profiles (
                    profileid, ip, total_flows
                ) VALUES (?, ?, COALESCE(
                    (SELECT total_flows + 1 FROM profiles WHERE profileid = ?),
                    1
                ))
                ''', (profileid, profileid.split('_')[-1] if '_' in profileid else '', profileid))
                
                self.con.commit()
                return True
                
            except sqlite3.Error as e:
                print(f"Error adding flow to SQLite: {e}")
                return False
    
    def get_flows_for_profile_tw(self, profileid: str, twid: str) -> List[Dict[str, Any]]:
        """
        Get flows from SQLite database for a specific profile and timewindow
        :param profileid: Profile ID (e.g., 'profile_192.168.1.1')
        :param twid: Timewindow ID (e.g., 'timewindow1')
        :return: List of flow dictionaries
        """
        with self.lock:
            try:
                cursor = self.con.cursor()
                
                query = """
                SELECT 
                    ts, dur, saddr, sport, daddr, dport, proto, state,
                    pkts, allbytes, spkts, sbytes, appproto, type_, dir_, uid,
                    confidence, threat_level, tag
                FROM flows 
                WHERE profileid = ? AND twid = ?
                ORDER BY ts
                """
                
                cursor.execute(query, (profileid, twid))
                rows = cursor.fetchall()
                
                flows = []
                for row in rows:
                    flow = {
                        "ts": row['ts'],
                        "dur": row['dur'],
                        "saddr": row['saddr'],
                        "sport": row['sport'],
                        "daddr": row['daddr'],
                        "dport": row['dport'],
                        "proto": row['proto'],
                        "state": row['state'],
                        "pkts": row['pkts'],
                        "allbytes": row['allbytes'],
                        "spkts": row['spkts'],
                        "sbytes": row['sbytes'],
                        "appproto": row['appproto'],
                        "type_": row['type_'],
                        "dir_": row['dir_'],
                        "uid": row['uid'],
                        "confidence": row['confidence'],
                        "threat_level": row['threat_level'],
                        "tag": row['tag']
                    }
                    flows.append(flow)
                
                return flows
                
            except sqlite3.Error as e:
                print(f"Error getting flows from SQLite: {e}")
                return []
    
    def get_flows_for_profile(self, profileid: str) -> List[Dict[str, Any]]:
        """
        Get all flows for a given profile from SQLite database
        :param profileid: Profile ID
        :return: List of flow dictionaries
        """
        with self.lock:
            try:
                cursor = self.con.cursor()
                
                query = """
                SELECT 
                    twid, ts, dur, saddr, sport, daddr, dport, proto, state,
                    pkts, allbytes, spkts, sbytes, appproto, type_, dir_, uid,
                    confidence, threat_level, tag
                FROM flows 
                WHERE profileid = ?
                ORDER BY twid, ts
                """
                
                cursor.execute(query, (profileid,))
                rows = cursor.fetchall()
                
                flows = []
                for row in rows:
                    flow = {
                        "twid": row['twid'],
                        "ts": row['ts'],
                        "dur": row['dur'],
                        "saddr": row['saddr'],
                        "sport": row['sport'],
                        "daddr": row['daddr'],
                        "dport": row['dport'],
                        "proto": row['proto'],
                        "state": row['state'],
                        "pkts": row['pkts'],
                        "allbytes": row['allbytes'],
                        "spkts": row['spkts'],
                        "sbytes": row['sbytes'],
                        "appproto": row['appproto'],
                        "type_": row['type_'],
                        "dir_": row['dir_'],
                        "uid": row['uid'],
                        "confidence": row['confidence'],
                        "threat_level": row['threat_level'],
                        "tag": row['tag']
                    }
                    flows.append(flow)
                
                return flows
                
            except sqlite3.Error as e:
                print(f"Error getting flows for profile from SQLite: {e}")
                return []
    
    def get_flow_count(self, profileid: str = None, twid: str = None) -> int:
        """
        Get count of flows
        :param profileid: Optional profile ID to filter by
        :param twid: Optional timewindow ID to filter by
        :return: Number of flows
        """
        with self.lock:
            try:
                cursor = self.con.cursor()
                
                if profileid and twid:
                    cursor.execute(
                        "SELECT COUNT(*) FROM flows WHERE profileid = ? AND twid = ?",
                        (profileid, twid)
                    )
                elif profileid:
                    cursor.execute(
                        "SELECT COUNT(*) FROM flows WHERE profileid = ?",
                        (profileid,)
                    )
                else:
                    cursor.execute("SELECT COUNT(*) FROM flows")
                
                result = cursor.fetchone()
                return result[0] if result else 0
                
            except sqlite3.Error as e:
                print(f"Error getting flow count from SQLite: {e}")
                return 0
    
    def add_alert(self, alert_data: Dict[str, Any]):
        """
        Add an alert to the database
        :param alert_data: Dictionary containing alert information
        """
        with self.lock:
            cursor = self.con.cursor()
            
            try:
                cursor.execute('''
                INSERT INTO alerts (
                    profileid, twid, alert_id, timestamp, evidence_id,
                    threat_level, confidence, category, description
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                ''', (
                    alert_data.get('profileid', ''),
                    alert_data.get('twid', ''),
                    alert_data.get('alert_id', ''),
                    alert_data.get('timestamp', 0.0),
                    alert_data.get('evidence_id', ''),
                    alert_data.get('threat_level', 'medium'),
                    alert_data.get('confidence', 0.5),
                    alert_data.get('category', ''),
                    alert_data.get('description', '')
                ))
                
                # Update profile alerts count
                cursor.execute('''
                UPDATE profiles 
                SET total_alerts = COALESCE(total_alerts, 0) + 1
                WHERE profileid = ?
                ''', (alert_data.get('profileid', ''),))
                
                self.con.commit()
                return True
                
            except sqlite3.Error as e:
                print(f"Error adding alert to SQLite: {e}")
                return False
    
    def get_alerts_for_profile_tw(self, profileid: str, twid: str) -> List[Dict[str, Any]]:
        """
        Get alerts for a specific profile and timewindow
        :param profileid: Profile ID
        :param twid: Timewindow ID
        :return: List of alert dictionaries
        """
        with self.lock:
            try:
                cursor = self.con.cursor()
                
                cursor.execute('''
                SELECT 
                    alert_id, timestamp, evidence_id, threat_level,
                    confidence, category, description
                FROM alerts 
                WHERE profileid = ? AND twid = ?
                ORDER BY timestamp
                ''', (profileid, twid))
                
                rows = cursor.fetchall()
                alerts = []
                for row in rows:
                    alert = {
                        "alert_id": row['alert_id'],
                        "timestamp": row['timestamp'],
                        "evidence_id": row['evidence_id'],
                        "threat_level": row['threat_level'],
                        "confidence": row['confidence'],
                        "category": row['category'],
                        "description": row['description']
                    }
                    alerts.append(alert)
                
                return alerts
                
            except sqlite3.Error as e:
                print(f"Error getting alerts from SQLite: {e}")
                return []
    
    def add_evidence(self, evidence_data: Dict[str, Any]):
        """
        Add evidence to the database
        :param evidence_data: Dictionary containing evidence information
        """
        with self.lock:
            cursor = self.con.cursor()
            
            try:
                cursor.execute('''
                INSERT INTO evidence (
                    profileid, twid, evidence_id, timestamp, attacker,
                    victim, description, threat_level, confidence,
                    category, tags
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                ''', (
                    evidence_data.get('profileid', ''),
                    evidence_data.get('twid', ''),
                    evidence_data.get('evidence_id', ''),
                    evidence_data.get('timestamp', 0.0),
                    evidence_data.get('attacker', ''),
                    evidence_data.get('victim', ''),
                    evidence_data.get('description', ''),
                    evidence_data.get('threat_level', 'medium'),
                    evidence_data.get('confidence', 0.5),
                    evidence_data.get('category', ''),
                    json.dumps(evidence_data.get('tags', [])) if evidence_data.get('tags') else None
                ))
                
                self.con.commit()
                return True
                
            except sqlite3.Error as e:
                print(f"Error adding evidence to SQLite: {e}")
                return False
    
    def get_evidence_for_profile_tw(self, profileid: str, twid: str) -> List[Dict[str, Any]]:
        """
        Get evidence for a specific profile and timewindow
        :param profileid: Profile ID
        :param twid: Timewindow ID
        :return: List of evidence dictionaries
        """
        with self.lock:
            try:
                cursor = self.con.cursor()
                
                cursor.execute('''
                SELECT 
                    evidence_id, timestamp, attacker, victim, description,
                    threat_level, confidence, category, tags
                FROM evidence 
                WHERE profileid = ? AND twid = ?
                ORDER BY timestamp
                ''', (profileid, twid))
                
                rows = cursor.fetchall()
                evidence_list = []
                for row in rows:
                    evidence = {
                        "evidence_id": row['evidence_id'],
                        "timestamp": row['timestamp'],
                        "attacker": row['attacker'],
                        "victim": row['victim'],
                        "description": row['description'],
                        "threat_level": row['threat_level'],
                        "confidence": row['confidence'],
                        "category": row['category'],
                        "tags": json.loads(row['tags']) if row['tags'] else []
                    }
                    evidence_list.append(evidence)
                
                return evidence_list
                
            except sqlite3.Error as e:
                print(f"Error getting evidence from SQLite: {e}")
                return []
    
    def get_profiles(self) -> List[str]:
        """
        Get all profile IDs from the database
        :return: List of profile IDs
        """
        with self.lock:
            try:
                cursor = self.con.cursor()
                cursor.execute("SELECT DISTINCT profileid FROM profiles ORDER BY profileid")
                rows = cursor.fetchall()
                return [row['profileid'] for row in rows]
            except sqlite3.Error as e:
                print(f"Error getting profiles from SQLite: {e}")
                return []
    
    def get_profile_info(self, profileid: str) -> Dict[str, Any]:
        """
        Get information about a specific profile
        :param profileid: Profile ID
        :return: Dictionary with profile information
        """
        with self.lock:
            try:
                cursor = self.con.cursor()
                cursor.execute('''
                SELECT ip, start_time, end_time, total_flows, total_alerts,
                       threat_level, tags
                FROM profiles 
                WHERE profileid = ?
                ''', (profileid,))
                
                row = cursor.fetchone()
                if row:
                    return {
                        "ip": row['ip'],
                        "start_time": row['start_time'],
                        "end_time": row['end_time'],
                        "total_flows": row['total_flows'],
                        "total_alerts": row['total_alerts'],
                        "threat_level": row['threat_level'],
                        "tags": json.loads(row['tags']) if row['tags'] else []
                    }
                return {}
                
            except sqlite3.Error as e:
                print(f"Error getting profile info from SQLite: {e}")
                return {}
    
    def close(self):
        """Close the database connection"""
        with self.lock:
            if hasattr(self, 'con'):
                self.con.commit()
                self.con.close()
    
    def __del__(self):
        """Destructor to ensure database is closed"""
        self.close()

