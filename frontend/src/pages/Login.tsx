import React, { useState } from 'react';
import { useNavigate } from 'react-router-dom';
import { Shield, Lock, User, Mail, Database } from 'lucide-react';
import { authAPI } from '../services/api';

interface LoginProps {
  onAuthSuccess: () => void;
}

export default function Login({ onAuthSuccess }: LoginProps) {
  const navigate = useNavigate();
  const [isLogin, setIsLogin] = useState(true);
  const [username, setUsername] = useState('');
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [role, setRole] = useState('Viewer');
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState('');
  const [success, setSuccess] = useState('');

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    setLoading(true);
    setError('');
    setSuccess('');

    try {
      if (isLogin) {
        await authAPI.login(username, password);
        onAuthSuccess();
        navigate('/');
      } else {
        await authAPI.register({ username, email, password, role });
        setSuccess('Account created successfully! Please login.');
        setIsLogin(true);
        setPassword('');
      }
    } catch (err: any) {
      setError(err.response?.data?.detail || 'Authentication failed. Please verify configurations.');
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="min-h-screen cyber-grid-bg bg-[#090d16] flex items-center justify-center px-4">
      <div className="max-w-md w-full cyber-card p-8 relative overflow-hidden">
        {/* Glow accent */}
        <div className="absolute -top-10 -left-10 w-40 h-40 bg-[#00f2fe] rounded-full blur-[100px] opacity-20 pointer-events-none"></div>
        <div className="absolute -bottom-10 -right-10 w-40 h-40 bg-[#9b51e0] rounded-full blur-[100px] opacity-15 pointer-events-none"></div>

        <div className="text-center mb-8 relative z-10">
          <div className="inline-flex p-3 bg-[#112240] border border-[#00f2fe]/30 rounded-2xl mb-4 shadow-lg shadow-[#00f2fe]/10">
            <Shield className="w-8 h-8 text-[#00f2fe] animate-pulse" />
          </div>
          <h2 className="text-2xl font-bold tracking-tight text-white mb-2">
            Supply Chain Scorer
          </h2>
          <p className="text-sm text-gray-400">
            Enterprise SBOM Risk Analysis & Vulnerability Mapping
          </p>
        </div>

        {error && (
          <div className="mb-4 p-3 bg-red-950/40 border border-red-500/50 rounded-lg text-red-200 text-xs flex items-center gap-2">
            <span className="w-2 h-2 rounded-full bg-red-500 animate-ping"></span>
            {error}
          </div>
        )}

        {success && (
          <div className="mb-4 p-3 bg-emerald-950/40 border border-emerald-500/50 rounded-lg text-emerald-250 text-xs">
            {success}
          </div>
        )}

        <form onSubmit={handleSubmit} className="space-y-4 relative z-10">
          <div>
            <label className="block text-xs font-semibold text-gray-300 uppercase tracking-wider mb-2">
              Username
            </label>
            <div className="relative">
              <User className="absolute left-3 top-2.5 h-5 w-5 text-gray-500" />
              <input
                type="text"
                required
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                placeholder="Enter username"
                className="w-full bg-[#111e35] border border-gray-800 rounded-lg py-2 pl-10 pr-4 text-white placeholder-gray-500 text-sm focus:outline-none focus:border-[#00f2fe]/70 focus:ring-1 focus:ring-[#00f2fe]/50"
              />
            </div>
          </div>

          {!isLogin && (
            <div>
              <label className="block text-xs font-semibold text-gray-300 uppercase tracking-wider mb-2">
                Email Address
              </label>
              <div className="relative">
                <Mail className="absolute left-3 top-2.5 h-5 w-5 text-gray-500" />
                <input
                  type="email"
                  required
                  value={email}
                  onChange={(e) => setEmail(e.target.value)}
                  placeholder="name@company.com"
                  className="w-full bg-[#111e35] border border-gray-800 rounded-lg py-2 pl-10 pr-4 text-white placeholder-gray-500 text-sm focus:outline-none focus:border-[#00f2fe]/70 focus:ring-1 focus:ring-[#00f2fe]/50"
                />
              </div>
            </div>
          )}

          <div>
            <label className="block text-xs font-semibold text-gray-300 uppercase tracking-wider mb-2">
              Secret Key
            </label>
            <div className="relative">
              <Lock className="absolute left-3 top-2.5 h-5 w-5 text-gray-500" />
              <input
                type="password"
                required
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder="••••••••"
                className="w-full bg-[#111e35] border border-gray-800 rounded-lg py-2 pl-10 pr-4 text-white placeholder-gray-500 text-sm focus:outline-none focus:border-[#00f2fe]/70 focus:ring-1 focus:ring-[#00f2fe]/50"
              />
            </div>
          </div>

          {!isLogin && (
            <div>
              <label className="block text-xs font-semibold text-gray-300 uppercase tracking-wider mb-2">
                Access Level / Role
              </label>
              <div className="relative">
                <Database className="absolute left-3 top-2.5 h-5 w-5 text-gray-500" />
                <select
                  value={role}
                  onChange={(e) => setRole(e.target.value)}
                  className="w-full bg-[#111e35] border border-gray-800 rounded-lg py-2 pl-10 pr-4 text-white text-sm focus:outline-none focus:border-[#00f2fe]/70 focus:ring-1 focus:ring-[#00f2fe]/50 appearance-none"
                >
                  <option value="Viewer">Viewer</option>
                  <option value="Developer">Developer</option>
                  <option value="Security Analyst">Security Analyst</option>
                  <option value="Admin">Admin</option>
                </select>
              </div>
            </div>
          )}

          <button
            type="submit"
            disabled={loading}
            className="w-full btn-cyber py-2.5 mt-2 flex items-center justify-center gap-2 cursor-pointer disabled:opacity-50"
          >
            {loading ? (
              <span className="w-5 h-5 border-2 border-slate-900 border-t-transparent rounded-full animate-spin"></span>
            ) : isLogin ? (
              'Initialize Session'
            ) : (
              'Register Account'
            )}
          </button>
        </form>

        <div className="mt-6 text-center text-xs relative z-10">
          <button
            onClick={() => setIsLogin(!isLogin)}
            className="text-gray-400 hover:text-[#00f2fe] transition-colors"
          >
            {isLogin ? (
              <>Don't have access? <span className="text-[#00f2fe] font-semibold underline">Register new profile</span></>
            ) : (
              <>Already registered? <span className="text-[#00f2fe] font-semibold underline">Login here</span></>
            )}
          </button>
        </div>
      </div>
    </div>
  );
}
