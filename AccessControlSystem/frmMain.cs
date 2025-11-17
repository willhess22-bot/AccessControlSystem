using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Data;
using System.Drawing;
using System.Linq;
using System.Net.Http;
using System.Net.Sockets;
using System.Text;
using System.Threading.Tasks;
using System.Windows.Forms;

namespace AccessControlSystem
{
    public partial class frmMain : Form
    {
        public frmMain()
        {
            InitializeComponent();
        }

        private void btnStart_Click(object sender, EventArgs e)
        {
            //發刷卡機命令及對應的NodeID
            AttendanceMachine(0x12, 0x01);
        }

        public void AttendanceMachine(int intCmd, int intNodeID)
        {
            string strMsg = string.Empty;

            if (!AttendanceMachineConnect("192.181.1.235", 1621, ref strMsg))
            {
                Console.WriteLine($"Attendance Machine Connect Error: {strMsg}");
                return;
            }

            switch(intCmd)
            {
                case 0x12:
                    GetataOfGetControllerParametersSendData(intNodeID);
                    break;
            }
        }

        private void GetataOfGetControllerParametersSendData(int intNodeID)
        {
            try
            {
                byte[] byteSendData = new byte[10];
                Array.Copy(ClsPublic.byteHead, 0, byteSendData, 0, 4);

                byteSendData[4] = 0x00;
                byteSendData[5] = 0x06;
                byteSendData[6] = (byte)intNodeID;
                byteSendData[7] = 0x12;
                byteSendData[8] = 0x00;
                byteSendData[9] = 0x00;

                byte[] bytes = new byte[byteSendData.Length - ClsPublic.byteHead.Length - 2];
                Array.Copy(byteSendData, 6, bytes, 0, bytes.Length);

                byte byteXOR = XOP(bytes);
                Array.Resize(ref byteSendData, byteSendData.Length + 1);

                byteSendData[byteSendData.Length - 1] = byteXOR;

                byte[] bytes2 = new byte[byteSendData.Length - ClsPublic.byteHead.Length - 2];
                Array.Copy(byteSendData, 6, bytes2, 0, bytes2.Length);

                byte byteSum = SUM(bytes2);
                Array.Resize(ref byteSendData, byteSendData.Length + 1);
                byteSendData[byteSendData.Length - 1] = byteSum;

                SendData(byteSendData);

                byte[] byteDataRev = new byte[9999];
                string strMsg = string.Empty;

                if (!RevData(ref byteDataRev, ref strMsg))
                {
                    ClsPublic.logger.Info("【GetataOfGetControllerParameters】NodeID = " + intNodeID + ", Error Msg = " + strMsg);
                }

                byte[] byteLen = new byte[2];

                Array.Copy(byteDataRev, ClsPublic.byteHead.Length, byteLen, 0, 2);
                Array.Reverse(byteLen);

                uint intLen = BitConverter.ToUInt16(byteLen, 0);

                byte[] byteData = new byte[intLen];
                Array.Copy(byteDataRev, ClsPublic.byteHead.Length + byteLen.Length, byteData, 0, byteData.Length);

                byte byteEchoCode = byteData[1];
                ClsPublic.logger.Info("【CheckEchoCode】EchoCode = " + byteEchoCode.ToString("X2"));

                if (!CheckEchoCode(intNodeID, byteEchoCode))
                {
                    ClsPublic.logger.Info("【GetataOfGetControllerParameters】Check EchoCode false!!");
                    return;
                }

                byte[] byteDataChk = new byte[byteData.Length - 4];
                Array.Copy(byteData, 2, byteDataChk, 0, byteData.Length - 4);

                ClsDataChecking clsDataChecking = new ClsDataChecking();
                clsDataChecking.CheckData(byteDataChk);

            }
            catch (Exception ex)
            {
                ClsPublic.logger.Info("【GetataOfGetControllerParameters】Exception Msg = " + ex.Message.ToString());
            }
        }

        private bool CheckEchoCode(int intNodeID, byte byteEchoCode)
        {
            try
            {
                switch(byteEchoCode)
                {
                    case (byte)ClsPublic.EchoCodeList.Echo_Requested_Data:
                    case (byte)ClsPublic.EchoCodeList.ACK:
                        break;

                    case (byte)ClsPublic.EchoCodeList.NACK:
                    case (byte)ClsPublic.EchoCodeList.AUTHERR:
                    case (byte)ClsPublic.EchoCodeList.NOTAG:
                    case (byte)ClsPublic.EchoCodeList.NOT_LOGIN_LEVEL2:
                    case (byte)ClsPublic.EchoCodeList.CRC8_Check_Error:
                    case (byte)ClsPublic.EchoCodeList.Data_Sector_Authenticated_Error:
                    case (byte)ClsPublic.EchoCodeList.Data_Sector_Not_Authenticated:
                    case (byte)ClsPublic.EchoCodeList.Reject_Command_For_Communication_Level_Error:
                    case (byte)ClsPublic.EchoCodeList.TCP_Linker_Operation_Timeout:
                    case (byte)ClsPublic.EchoCodeList.TCP_Keep_Alive:                        
                        return false;
                        break;
                }

                return true;
            }
            catch(Exception ex)
            {
                return false;
            }
        }

        private bool RevData(ref byte[] byteDataRev, ref string strMsg)
        {
            try
            {
                NetworkStream netStream = ClsPublic.tcpClient.GetStream();

                if (!netStream.CanRead)
                {
                    ClsPublic.logger.Info("【RevData】Receive Data can't read!!");
                    return false;
                }

                byte[] bytes = new byte[ClsPublic.tcpClient.ReceiveBufferSize];
                int numBytesRead = netStream.Read(bytes, 0, (int)ClsPublic.tcpClient.ReceiveBufferSize);

                if (numBytesRead <= 0)
                {
                    strMsg = "Hosy receive data len = 0";
                    return false;
                }

                byte[] bytesRead = new byte[numBytesRead];
                Array.Copy(bytes, bytesRead, numBytesRead);

                ClsPublic.logger.Info("Receive Data = " + BitConverter.ToString(bytesRead));
                Array.Resize(ref byteDataRev, bytesRead.Length);
                Array.Copy(bytesRead, 0, byteDataRev, 0, bytesRead.Length);

                return true;
            }
            catch (ArgumentNullException A)
            {
                strMsg = "【RevData】 - ArgumentNullException:{0}" + A;
                ClsPublic.logger.Info(strMsg);
                return false;
            }
            catch (SocketException S)
            {
                strMsg = "【RevData】 - SocketException:{0}" + S;
                ClsPublic.logger.Info(strMsg);
                return false;
            }
            catch (Exception ex)
            {
                strMsg = "【RevData】 - RevData Exception = " + ex.ToString();
                ClsPublic.logger.Info(strMsg);
                return false;
            }
        }

        private void SendData(byte[] byteData)
        {
            try
            {

                NetworkStream netStream = ClsPublic.tcpClient.GetStream();

                if (netStream.CanWrite)
                {
                    netStream.Write(byteData, 0, byteData.Length);
                    ClsPublic.logger.Info("Send Data = " + BitConverter.ToString(byteData));
                }
                else
                {
                    ClsPublic.logger.Info("TCPIP Error ");
                }
            }
            catch (ArgumentNullException A)
            {
                ClsPublic.logger.Info("【SendData】 - ArgumentNullException:{0}" + A);
            }
            catch (SocketException S)
            {
                ClsPublic.logger.Info("【SendData】 - SocketException:{0}" + S);
            }
            catch (Exception ex)
            {
                ClsPublic.logger.Info("【SendData】 - SendData Exception = " + ex.ToString());
            }

        }

        private byte SUM(byte[] byteSum)
        {
            byte byteRst = 0x00;

            for (int i = 0; i <= byteSum.Length - 1; i++)
            {
                byteRst += byteSum[i];
            }

            return byteRst;
        }

        private byte XOP(byte[] byteXor)
        {
            byte byteRst = 0xFF;

            for (int i = 0; i <= byteXor.Length - 1; i++)
            {
                byteRst =  (byte)(byteRst ^ byteXor[i]);
            }

            return byteRst;
        }

        public bool AttendanceMachineConnect(string strIP, int intPort, ref string strMsg)
        {
            try
            {

                ClsPublic.tcpClient = new TcpClient();
                ClsPublic.tcpClient.Connect(strIP, intPort);
                ClsPublic.tcpClient.NoDelay = false;

                if (!ClsPublic.tcpClient.Connected)
                {
                    strMsg = DateTime.Now.ToString("yyyy/MM/dd HH:mm:ss.fff") + " " + "Connect Error!!";
                    ClsPublic.logger.Info("【AttendanceMachineConnect】IP = " + strIP + ", Connect Error!!");
                    return false;
                }

                return true;
            }
            catch (SocketException e)
            {
                Console.WriteLine($"SocketException: {e.Message}");
                strMsg = $"SocketException: {e.Message}";
                return false;
            }
            catch (Exception e)
            {
                Console.WriteLine($"Error: {e.Message}");
                strMsg = $"Error: {e.Message}";
                return false;

            }
        }
    }
}
