using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using System.Threading.Tasks;

namespace AccessControlSystem
{
    internal class ClsDataChecking
    {
        public void CheckData(byte[] byteData)
        {
            EchoDataOfGetControllerOptionParameters_SubCode_00H(byteData);
        }

        private void EchoDataOfGetControllerOptionParameters_SubCode_00H(byte[] byteData)
        {
            
        }

    }
}
