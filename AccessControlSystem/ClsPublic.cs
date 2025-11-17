using NLog;
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading.Tasks;

namespace AccessControlSystem
{
    internal class ClsPublic
    {
        public enum EchoCodeList : byte
        {
            Echo_Requested_Data = 0x03,
            ACK = 0x04,
            NACK = 0x05,
            AUTHERR = 0x06,
            NOTAG = 0x07,
            NOT_LOGIN_LEVEL2 = 0x08,
            CRC8_Check_Error = 0x09,
            Data_Sector_Not_Authenticated = 0x0A,
            Data_Sector_Authenticated_Error = 0x0B,
            Reject_Command_For_Communication_Level_Error = 0x0C,
            TCP_Linker_Operation_Timeout = 0x0D,
            TCP_Keep_Alive = 0x0E
        }

        public static Logger logger = NLog.LogManager.GetCurrentClassLogger();

        public static TcpClient tcpClient;
        public static NetworkStream stream;

        public static byte[] byteHead = new byte[] { 0xFF, 0x00, 0x5A, 0xA5 };
    }

    public class IniHelper
    {
        [DllImport("kernel32", CharSet = CharSet.Unicode)]//回傳0表示失敗,非0為成功
        private static extern long WritePrivateProfileString(string section, string key, string val, string filePath);
        [DllImport("kernel32", CharSet = CharSet.Unicode)]//回傳取得字串緩沖區的長度
        private static extern long GetPrivateProfileString(string section, string key, string def, StringBuilder retVal, int size, string filePath);

        /// <summary>
        /// 讀取ini檔案
        /// </summary>
        /// <param name="Section">名稱</param>
        /// <param name="Key">關鍵字</param>
        /// <param name="defaultText">默認值</param>
        /// <param name="iniFilePath">ini檔案地址</param>
        /// <returns></returns>
        public static string GetValue(string Section, string Key, string defaultText, string iniFilePath)
        {
            if (File.Exists(iniFilePath))
            {
                StringBuilder temp = new StringBuilder(1024);
                GetPrivateProfileString(Section, Key, defaultText, temp, 1024, iniFilePath);
                return temp.ToString();
            }
            else
            {
                return defaultText;
            }
        }

        /// <summary>
        /// 寫入ini檔案
        /// </summary>
        /// <param name="Section">名稱</param>
        /// <param name="Key">關鍵字</param>
        /// <param name="defaultText">默認值</param>
        /// <param name="iniFilePath">ini檔案地址</param>
        /// <returns></returns>
        public static bool SetValue(string Section, string Key, string Value, string iniFilePath)
        {
            var pat = Path.GetDirectoryName(iniFilePath);
            if (Directory.Exists(pat) == false)
            {
                Directory.CreateDirectory(pat);
            }
            if (File.Exists(iniFilePath) == false)
            {
                File.Create(iniFilePath).Close();
            }
            long OpStation = WritePrivateProfileString(Section, Key, Value, iniFilePath);
            if (OpStation == 0)
            {
                return false;
            }
            else
            {
                return true;
            }
        }
    }
}
